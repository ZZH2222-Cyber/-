# testcases/security/detector_core.py
"""安全检测核心：payload 注入、请求发送、漏洞启发式判断、信息收集。"""

import logging
import re
from copy import deepcopy
from typing import Any, Callable, Dict, List, Optional, Tuple

from requests import Response
from requests.exceptions import RequestException

from core.request_handler import RequestHandler
from testcases.security.auth_handler import AuthManager
from testcases.security.bug_logger import VulnerabilityRecord

logger = logging.getLogger(__name__)


class SecurityDetector:
    """协调 RequestHandler、认证与 payload 列表，执行检测并汇总 bug_info_list。"""

    def __init__(
        self,
        request_handler: RequestHandler,
        auth_manager: AuthManager,
        sql_payloads: List[str],
        xss_payloads: List[str],
    ) -> None:
        """注入依赖与 payload 列表（内置 + 自定义合并结果）。

        参数：
            request_handler: 原项目 HTTP 封装。
            auth_manager: 认证管理（获取 Bearer 等）。
            sql_payloads: SQL 注入检测用 payload 列表。
            xss_payloads: XSS 检测用 payload 列表。
        """
        self._request_handler = request_handler
        self._auth_manager = auth_manager
        self._sql_payloads = list(sql_payloads)
        self._xss_payloads = list(xss_payloads)
        self.bug_info_list: List[VulnerabilityRecord] = []

    @staticmethod
    def _resolve_path(template: str, path_params: Dict[str, Any]) -> str:
        """将 Flask 风格路径模板转为实际路径。"""
        result = template
        for key, value in path_params.items():
            result = re.sub(rf"<int:{re.escape(key)}>", str(value), result)
            result = re.sub(rf"<{re.escape(key)}>", str(value), result)
        return result

    def _build_headers(self, cfg: Dict[str, Any]) -> Dict[str, str]:
        """按 need_auth 组装请求头；无 Token 时记录调试信息便于排查鉴权失败。"""
        if not cfg.get("need_auth"):
            return {}
        headers = self._auth_manager.build_auth_headers()
        if not headers:
            logger.debug(
                "接口需要认证但未拿到 Token（请检查 SECURITY_TEST_USERNAME/PASSWORD）：%s",
                cfg.get("interface"),
            )
        return headers

    def _dispatch_request(
        self,
        cfg: Dict[str, Any],
        param_name: str,
        payload: str,
    ) -> Tuple[Response, str]:
        """按 interface_config 的 method/param_type 发送请求，返回响应与相对路径说明。"""
        headers = self._build_headers(cfg)
        method = str(cfg["method"]).upper()
        param_type = str(cfg["param_type"])
        template = str(cfg["interface"])
        defaults = deepcopy(cfg["default_data"]) if cfg.get("default_data") else {}

        if method == "GET":
            if param_type == "query":
                params = deepcopy(defaults)
                params[param_name] = payload
                url = self._resolve_path(template, {}) if "<" in template else template
                resp = self._request_handler.get(url, params=params, headers=headers)
                return resp, url
            if param_type == "path":
                path_data = deepcopy(defaults)
                path_data[param_name] = payload
                url = self._resolve_path(template, path_data)
                resp = self._request_handler.get(url, headers=headers)
                return resp, url
            raise ValueError(f"GET 与 param_type={param_type} 未实现")

        if method == "POST":
            url = template
            if "<" in template:
                url = self._resolve_path(template, defaults)
            if param_type == "JSON":
                body = deepcopy(defaults)
                body[param_name] = payload
                resp = self._request_handler.post(url, json=body, headers=headers)
                return resp, url
            if param_type == "form":
                body = deepcopy(defaults)
                body[param_name] = payload
                resp = self._request_handler.post(url, data=body, headers=headers)
                return resp, url
            if param_type == "path":
                path_data = deepcopy(defaults)
                path_data[param_name] = payload
                url = self._resolve_path(template, path_data)
                resp = self._request_handler.post(url, headers=headers)
                return resp, url
            raise ValueError(f"POST 与 param_type={param_type} 未实现")

        raise ValueError(f"不支持的 HTTP 方法：{method}")

    @staticmethod
    def _heuristic_sql_vulnerable(response: Response, payload: str) -> bool:
        """基于响应内容的 SQL 注入启发式判断（含常见 ORM/驱动报错关键词）。"""
        try:
            text = (response.text or "").lower()
        except Exception:
            return False
        error_markers = (
            "sql syntax",
            "sqlite",
            "mysql",
            "postgresql",
            "ora-",
            "syntax error",
            "unclosed quotation",
            "sqlite3.operationalerror",
            "pymysql.err",
            "psycopg2",
        )
        # 报错型：5xx 或 4xx 且体中出现数据库相关片段
        if response.status_code >= 400 and any(m in text for m in error_markers):
            return True
        return False

    @staticmethod
    def _heuristic_xss_vulnerable(response: Response, payload: str) -> bool:
        """基于响应是否回显 payload 的 XSS 启发式判断。"""
        if not payload:
            return False
        try:
            body = response.text or ""
        except Exception:
            return False
        return payload in body

    def run_on_interface(
        self,
        interface_cfg: Dict[str, Any],
        scan_sql: bool = True,
        scan_xss: bool = True,
    ) -> List[VulnerabilityRecord]:
        """对单条接口配置执行 SQL / XSS 检测，返回本接口命中列表（不写入 self.bug_info_list）。"""
        findings: List[VulnerabilityRecord] = []
        param_names = list(interface_cfg.get("default_data", {}).keys())
        if not param_names:
            logger.warning("接口无 default_data 参数可注入，跳过：%s", interface_cfg.get("interface"))

        for param_name in param_names:
            if scan_sql:
                for p in self._sql_payloads:
                    record = self._probe_payload(
                        interface_cfg, param_name, p, "SQL_INJECTION", self._heuristic_sql_vulnerable
                    )
                    if record:
                        findings.append(record)

            if scan_xss:
                for p in self._xss_payloads:
                    record = self._probe_payload(
                        interface_cfg, param_name, p, "XSS", self._heuristic_xss_vulnerable
                    )
                    if record:
                        findings.append(record)

        return findings

    def detect_single_interface(
        self,
        interface_cfg: Dict[str, Any],
        scan_sql: bool = True,
        scan_xss: bool = True,
    ) -> List[VulnerabilityRecord]:
        """单接口检测，结果写入 ``bug_info_list``。"""
        self.bug_info_list = []
        try:
            self.bug_info_list.extend(self.run_on_interface(interface_cfg, scan_sql=scan_sql, scan_xss=scan_xss))
        except Exception:
            logger.exception("单接口检测过程异常（已保留空结果）：%s", interface_cfg.get("interface"))
        logger.info("单接口检测完成：%s，记录数 %s", interface_cfg.get("interface"), len(self.bug_info_list))
        return list(self.bug_info_list)

    def detect_all_interfaces(
        self,
        interfaces: List[Dict[str, Any]],
        scan_sql: bool = True,
        scan_xss: bool = True,
    ) -> List[VulnerabilityRecord]:
        """批量检测；单接口异常时记录日志并继续其余接口。"""
        self.bug_info_list = []
        total = len(interfaces)
        for idx, cfg in enumerate(interfaces, start=1):
            logger.info("检测进度 %s/%s：%s %s", idx, total, cfg.get("method"), cfg.get("interface"))
            try:
                self.bug_info_list.extend(
                    self.run_on_interface(cfg, scan_sql=scan_sql, scan_xss=scan_xss)
                )
            except Exception:
                logger.exception(
                    "接口检测异常已跳过并继续：%s %s",
                    cfg.get("method"),
                    cfg.get("interface"),
                )
        logger.info("批量检测完成，总记录数 %s", len(self.bug_info_list))
        return list(self.bug_info_list)

    def run_batch(
        self,
        interfaces: List[Dict[str, Any]],
        scan_sql: bool = True,
        scan_xss: bool = True,
    ) -> List[VulnerabilityRecord]:
        """兼容旧调用：批量检测但不依赖 ``bug_info_list``，单条失败不中断。"""
        all_findings: List[VulnerabilityRecord] = []
        for cfg in interfaces:
            try:
                all_findings.extend(self.run_on_interface(cfg, scan_sql=scan_sql, scan_xss=scan_xss))
            except Exception:
                logger.exception("run_batch 单接口异常已跳过：%s", cfg.get("interface"))
        return all_findings

    def _probe_payload(
        self,
        cfg: Dict[str, Any],
        param_name: str,
        payload: str,
        vuln_label: str,
        judge: Callable[[Response, str], bool],
    ) -> Optional[VulnerabilityRecord]:
        """对单个参数注入 payload 并判断；请求与判定阶段异常均转为 DETECTION_ERROR 或忽略。"""
        try:
            resp, target_path = self._dispatch_request(cfg, param_name, payload)
        except (RequestException, ValueError) as e:
            err = str(e)
            logger.warning("请求失败 %s %s: %s", cfg.get("method"), cfg.get("interface"), err)
            return VulnerabilityRecord(
                vuln_type="DETECTION_ERROR",
                target_path=str(cfg.get("interface", "")),
                http_method=str(cfg.get("method", "")),
                payload=payload,
                inject_param=param_name,
                status_code=0,
                response_snippet="",
                reason="请求超时、连接失败或参数不合法，未完成该次探测",
                error_message=err,
                extra={"expected_scan": vuln_label},
            )
        except Exception as e:
            logger.exception("派发请求未预期异常：%s", e)
            return VulnerabilityRecord(
                vuln_type="DETECTION_ERROR",
                target_path=str(cfg.get("interface", "")),
                http_method=str(cfg.get("method", "")),
                payload=payload,
                inject_param=param_name,
                status_code=0,
                response_snippet="",
                reason="派发请求阶段发生未预期异常",
                error_message=str(e),
                extra={"expected_scan": vuln_label},
            )

        try:
            snippet = (resp.text or "")[:2000]
        except Exception as e:
            logger.warning("读取响应正文失败：%s", e)
            snippet = ""

        try:
            if judge(resp, payload):
                return VulnerabilityRecord(
                    vuln_type=vuln_label,
                    target_path=target_path,
                    http_method=str(cfg.get("method", "")),
                    payload=payload,
                    inject_param=param_name,
                    status_code=resp.status_code,
                    response_snippet=snippet,
                    reason="响应特征符合当前启发式规则，需人工复核",
                )
        except Exception as e:
            logger.exception("漏洞启发式判定异常，本 payload 跳过：%s", e)
        return None
