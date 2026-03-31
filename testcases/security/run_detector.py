# testcases/security/run_detector.py
"""主执行模块：命令行解析、模块整合、一键触发安全检测（唯一入口）。

本模块严格复用原项目基础组件：
    - config/settings.py：BASE_URL、TIMEOUT、统一 logging 初始化
    - core/request_handler.py：RequestHandler（统一请求/异常/超时/日志）

说明：
    - 支持单接口/批量接口检测
    - 支持从 txt 文件加载自定义 payload（SQL/XSS 混合）
"""

import argparse
import logging
import os
import sys
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

# 项目根目录加入 path，支持：python testcases/security/run_detector.py
_PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

import config.settings  # noqa: F401  触发项目统一 setup_logging

from config.settings import BASE_URL, TIMEOUT
from core.request_handler import RequestHandler
from testcases.security.auth_handler import AuthManager
from testcases.security.bug_logger import BugLogGenerator
from testcases.security.detector_core import SecurityDetector
from testcases.security.interface_config import get_all_interfaces, get_interface_config
from testcases.security.payload_config import (
    SQL_INJECT_PAYLOADS,
    XSS_PAYLOADS,
    load_custom_payload,
)

logger = logging.getLogger(__name__)

_CUSTOM_PAYLOAD_PATH: Optional[str] = None


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    """命令行参数解析（仅保留项目文档约定的两个可选参数）。"""
    parser = argparse.ArgumentParser(
        description="接口 SQL 注入 / XSS 自动化渗透检测（单接口或批量）",
    )
    parser.add_argument(
        "--interface",
        type=str,
        default=None,
        help="指定单接口检测，值为接口路径（如 /api/login）；不指定则批量检测所有接口",
    )
    parser.add_argument(
        "--custom-payload",
        dest="custom_payload_path",
        type=str,
        default=None,
        help="指定自定义 payload 的 txt 文件路径（SQL/XSS 混合，按行读取并去重）",
    )
    return parser.parse_args(argv)


def _dedupe_preserve_order(items: List[str]) -> List[str]:
    """字符串列表去重并保持首次出现顺序。"""
    seen = set()
    out: List[str] = []
    for x in items:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out


def init_all_instances(custom_payload_path: Optional[str] = None) -> Tuple[RequestHandler, AuthManager, SecurityDetector]:
    """初始化所有核心模块实例，并加载 payload（内置 + 自定义）。"""
    request_handler = RequestHandler(base_url=BASE_URL, timeout=TIMEOUT)
    auth_manager = AuthManager(
        request_handler,
        username=os.environ.get("SECURITY_TEST_USERNAME"),
        password=os.environ.get("SECURITY_TEST_PASSWORD"),
    )
    try:
        auth_manager.get_token()
    except Exception:
        # Token 获取失败不应中断整体流程：仍可检测无需认证接口，或记录 DETECTION_ERROR
        logger.exception("获取认证 Token 失败，后续将继续执行检测")
    logger.info("已初始化检测实例：BASE_URL=%s TIMEOUT=%ss", BASE_URL, TIMEOUT)

    sql_payloads = _dedupe_preserve_order(list(SQL_INJECT_PAYLOADS))
    xss_payloads = _dedupe_preserve_order(list(XSS_PAYLOADS))
    if custom_payload_path:
        extra = load_custom_payload(custom_payload_path)
        if extra:
            logger.info("已追加自定义 payload %s 条（同时用于 SQL 与 XSS）", len(extra))
        sql_payloads = _dedupe_preserve_order(sql_payloads + extra)
        xss_payloads = _dedupe_preserve_order(xss_payloads + extra)
    else:
        logger.info("未指定自定义 payload 文件，仅使用内置 payload")

    security_detector = SecurityDetector(request_handler, auth_manager, sql_payloads, xss_payloads)
    return request_handler, auth_manager, security_detector


def run_detection(interface: Optional[str] = None) -> list:
    """执行检测流程（单接口/批量），返回漏洞信息列表。"""
    request_handler, auth_manager, security_detector = init_all_instances(_CUSTOM_PAYLOAD_PATH)
    _ = (request_handler, auth_manager)

    if interface:
        cfg = get_interface_config(interface)
        if not cfg:
            logger.error("未找到接口配置：%s", interface)
            return []
        security_detector.detect_single_interface(cfg)
        return list(security_detector.bug_info_list)

    all_cfgs = get_all_interfaces()
    security_detector.detect_all_interfaces(all_cfgs)
    return list(security_detector.bug_info_list)


def main() -> None:
    """整合所有流程：检测 → 日志生成 → 摘要输出。"""
    global _CUSTOM_PAYLOAD_PATH

    args = parse_args()
    _CUSTOM_PAYLOAD_PATH = args.custom_payload_path

    logger.info("开始安全检测：interface=%s custom_payload=%s", args.interface, args.custom_payload_path)

    try:
        bug_info_list = run_detection(interface=args.interface)
    except Exception:
        logger.exception("检测过程发生异常，已降级为空结果")
        bug_info_list = []

    if bug_info_list:
        generator = BugLogGenerator(bug_info_list)
        log_path = generator.save_md_log()
        if log_path:
            logger.info("Bug 日志已保存：%s", log_path)
        BugLogGenerator.print_bug_summary(bug_info_list)
    else:
        logger.info("本次接口安全检测未发现任何SQL注入/XSS漏洞")


if __name__ == "__main__":
    main()
