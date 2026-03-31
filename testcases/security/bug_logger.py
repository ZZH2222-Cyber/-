# testcases/security/bug_logger.py
"""Bug 日志模块：漏洞信息结构化、Markdown 汇总报告生成与落盘（含去敏安全审查）。"""

import logging
import os
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Mapping, Union

from config.settings import PROJECT_ROOT, SECURITY_BUG_LOG_DIR, SENSITIVE_KEYS

logger = logging.getLogger(__name__)

# 标准化漏洞字典键名（Markdown 详情表列顺序，与内部归一化字段一致）
STANDARD_VULN_KEYS: List[str] = [
    "vuln_type",
    "risk_level",
    "target_path",
    "http_method",
    "inject_param",
    "payload",
    "status_code",
    "reason",
    "response_snippet",
    "error_message",
]

# 风险级别排序权重（表内按风险倒序：高危在前）
_RISK_SORT_WEIGHT: Dict[str, int] = {"高危": 3, "中危": 2, "低危": 1, "未知": 0}

# 文档内参考说明（可按原项目文档实际 URL 修改）
PROJECT_DOCS_REFERENCE: str = (
    f"原项目文档目录：`{os.path.join(PROJECT_ROOT, 'docs')}` "
    "（接口自动化测试 / 安全测试说明请以该目录下 Markdown 为准）"
)


def _infer_risk_level(vuln_type: str) -> str:
    """根据漏洞类型推断风险级别（用于统计与排序，非检测结论）。"""
    vt = (vuln_type or "").upper()
    if vt == "SQL_INJECTION":
        return "高危"
    if vt == "XSS":
        return "中危"
    if vt == "DETECTION_ERROR":
        return "中危"
    return "中危"


def security_review_mask_text(text: str, max_len: int = 800) -> str:
    """安全审查：对日志/控制台输出做去敏与截断，避免泄露口令、Token 等。

    参数：
        text: 原始文本。
        max_len: 单字段最大保留长度（超出截断并加省略说明）。

    返回：
        去敏并截断后的安全展示字符串。
    """
    if text is None:
        return ""
    s = str(text)
    # Bearer / JWT 形态
    s = re.sub(
        r"(?i)(bearer\s+)([a-z0-9\-_]+\.[a-z0-9\-_]+\.[a-z0-9\-_]+)",
        r"\1******",
        s,
    )
    s = re.sub(r"(?i)(token|access_token|refresh_token|password|pwd|secret)\s*[:=]\s*\S+", r"\1=******", s)
    for key in SENSITIVE_KEYS:
        pattern = rf"(?i)({re.escape(key)})\s*[:=]\s*(\S+)"
        s = re.sub(pattern, r"\1=******", s)
    if len(s) > max_len:
        s = s[:max_len] + "\n…（已截断，完整内容未写入日志）"
    return s


def security_review_normalize_dict(data: Mapping[str, Any]) -> Dict[str, Any]:
    """对字典类附加字段做递归去敏（仅用于展示）。"""
    out: Dict[str, Any] = {}
    for k, v in data.items():
        key_lower = str(k).lower()
        if key_lower in {x.lower() for x in SENSITIVE_KEYS}:
            out[k] = "******"
        elif isinstance(v, str):
            out[k] = security_review_mask_text(v, max_len=400)
        elif isinstance(v, dict):
            out[k] = security_review_normalize_dict(v)
        else:
            out[k] = v
    return out


@dataclass
class VulnerabilityRecord:
    """单条漏洞记录（检测核心模块输出结构，可与标准化字典互转）。"""

    vuln_type: str
    target_path: str
    http_method: str
    payload: str
    inject_param: str = ""
    status_code: int = 0
    response_snippet: str = ""
    reason: str = ""
    error_message: str = ""
    extra: Dict[str, Any] = field(default_factory=dict)


def vulnerability_to_standard_dict(item: Union[VulnerabilityRecord, Mapping[str, Any]]) -> Dict[str, Any]:
    """将 VulnerabilityRecord 或已有字典转为标准化漏洞字典（表格列数据源）。"""
    if isinstance(item, VulnerabilityRecord):
        raw = asdict(item)
        extra = raw.pop("extra", {}) or {}
    elif isinstance(item, Mapping):
        raw = dict(item)
        extra = raw.pop("extra", {}) if "extra" in raw else {}
    else:
        raise TypeError(f"不支持的漏洞记录类型：{type(item)!r}")

    risk = raw.get("risk_level")
    if not risk:
        risk = _infer_risk_level(str(raw.get("vuln_type", "")))
    row = {
        "vuln_type": str(raw.get("vuln_type", "")),
        "risk_level": str(risk),
        "target_path": str(raw.get("target_path", "")),
        "http_method": str(raw.get("http_method", "")),
        "inject_param": str(raw.get("inject_param", "")),
        "payload": str(raw.get("payload", "")),
        "status_code": raw.get("status_code", 0),
        "reason": str(raw.get("reason", "")),
        "response_snippet": str(raw.get("response_snippet", "")),
        "error_message": str(raw.get("error_message", "")),
    }
    if extra:
        row["extra"] = extra
    return row


def _safe_vulnerability_row(item: Any) -> Dict[str, Any]:
    """将单条漏洞记录转为标准字典；异常时返回占位行，不中断报告生成。"""
    try:
        return vulnerability_to_standard_dict(item)
    except Exception as e:
        logger.warning("漏洞记录归一化失败，已写入占位行：%s", e, exc_info=True)
        return {
            "vuln_type": "LOG_PARSE_ERROR",
            "risk_level": "未知",
            "target_path": "",
            "http_method": "",
            "inject_param": "",
            "payload": "",
            "status_code": 0,
            "reason": "记录结构异常，无法正常展示",
            "response_snippet": "",
            "error_message": security_review_mask_text(str(e), max_len=200),
        }


def _sanitize_row_for_output(row: Dict[str, Any]) -> Dict[str, Any]:
    """写入 Markdown / 打印前的安全审查行数据。"""
    out = dict(row)
    for key in ("payload", "response_snippet", "error_message", "reason"):
        if key in out and isinstance(out[key], str):
            out[key] = security_review_mask_text(out[key], max_len=1200)
    ex = out.get("extra")
    if isinstance(ex, dict):
        out["extra"] = security_review_normalize_dict(ex)
    return out


def _escape_md_cell(value: Any) -> str:
    """Markdown 表格单元格转义（换行与竖线）。"""
    s = str(value).replace("\r\n", "\n").replace("\r", "\n")
    s = s.replace("|", "\\|").replace("\n", "<br>")
    return s


class BugLogGenerator:
    """将漏洞信息列表生成为一份 Markdown 格式安全测试 Bug 日志并保存。"""

    def __init__(self, bug_info_list: list) -> None:
        """初始化。

        参数：
            bug_info_list: 检测核心返回的漏洞信息列表（``VulnerabilityRecord`` 或标准化字典均可）。
        """
        self.bug_info_list: List[Any] = list(bug_info_list) if bug_info_list else []
        self.log_dir: str = os.path.normpath(SECURITY_BUG_LOG_DIR)
        now = datetime.now()
        self.detect_time: str = now.strftime("%Y-%m-%d %H:%M:%S")
        self._file_ts: str = now.strftime("%Y%m%d_%H%M%S")

    def __create_log_dir(self) -> bool:
        """检查并创建日志目录；失败则记录日志并返回 False。"""
        try:
            os.makedirs(self.log_dir, exist_ok=True)
            return True
        except OSError as e:
            logger.error("创建 Bug 日志目录失败，终止生成：%s，错误：%s", self.log_dir, e, exc_info=True)
            return False

    def __classify_vul_count(self) -> Dict[str, int]:
        """统计漏洞数量：总数、SQL、XSS、高危、中危。"""
        rows = [_safe_vulnerability_row(x) for x in self.bug_info_list]
        total = len(rows)
        sql_inject = sum(1 for r in rows if str(r.get("vuln_type", "")).upper() == "SQL_INJECTION")
        xss = sum(1 for r in rows if str(r.get("vuln_type", "")).upper() == "XSS")
        high_risk = sum(1 for r in rows if r.get("risk_level") == "高危")
        medium_risk = sum(1 for r in rows if r.get("risk_level") == "中危")
        return {
            "total": total,
            "sql_inject": sql_inject,
            "xss": xss,
            "high_risk": high_risk,
            "medium_risk": medium_risk,
        }

    def _unique_interface_count(self) -> int:
        """本批记录中去重的接口数（method + path）。"""
        keys = set()
        for item in self.bug_info_list:
            r = _safe_vulnerability_row(item)
            keys.add((r.get("http_method", ""), r.get("target_path", "")))
        return len(keys)

    def generate_md_content(self) -> str:
        """生成符合文档规范的 Markdown 日志正文（UTF-8 字符串）。"""
        try:
            return self._generate_md_content_impl()
        except Exception:
            logger.exception("生成 Markdown 正文失败，返回降级说明页")
            return (
                f"# 接口自动化安全检测Bug日志_{self.detect_time}\n\n"
                "## 错误说明\n\n"
                "报告生成过程发生异常，请查看项目日志文件获取堆栈信息。\n"
            )

    def _generate_md_content_impl(self) -> str:
        """实际拼装 Markdown（由 generate_md_content 包裹异常处理）。"""
        stats = self.__classify_vul_count()
        iface_count = self._unique_interface_count()

        lines: List[str] = [
            f"# 接口自动化安全检测Bug日志_{self.detect_time}",
            "",
            "## 检测概览",
            "",
            f"- **检测时间**：{self.detect_time}",
            f"- **检测接口总数（本日志涉及去重接口数）**：{iface_count}",
            f"- **漏洞统计**：总计 {stats['total']} 条；SQL 注入 {stats['sql_inject']} 条；"
            f"XSS {stats['xss']} 条；高危 {stats['high_risk']} 条；中危 {stats['medium_risk']} 条",
            "- **日志说明**：本文件由安全检测子模块根据单次批量检测结果自动生成；"
            "字段已做脱敏与截断处理，完整原始响应请仅在受控环境中查看。",
            "",
            "## 漏洞详情表",
            "",
        ]

        header = "| " + " | ".join(STANDARD_VULN_KEYS) + " |"
        sep = "| " + " | ".join(["---"] * len(STANDARD_VULN_KEYS)) + " |"
        lines.extend([header, sep])

        normalized: List[Dict[str, Any]] = []
        for item in self.bug_info_list:
            row = _safe_vulnerability_row(item)
            row = _sanitize_row_for_output(row)
            normalized.append(row)

        normalized.sort(
            key=lambda r: _RISK_SORT_WEIGHT.get(str(r.get("risk_level", "")), 0),
            reverse=True,
        )

        for row in normalized:
            cells = []
            for key in STANDARD_VULN_KEYS:
                cells.append(_escape_md_cell(row.get(key, "")))
            lines.append("| " + " | ".join(cells) + " |")

        lines.extend(
            [
                "",
                "## 通用修复建议",
                "",
                "### SQL 注入",
                "- 使用参数化查询（预编译语句 / ORM 绑定参数），**禁止**将用户输入直接拼入 SQL。",
                "- 最小权限数据库账号，禁用多余存储过程与多语句执行。",
                "",
                "### XSS（跨站脚本）",
                "- 对输出到 HTML 的上下文做 **HTML 实体转义**（按上下文选用合适编码）。",
                "- 过滤或禁用危险标签与事件属性（如 `script`、`onerror`、`javascript:` 协议等），必要时采用 CSP。",
                "",
                "## 备注",
                "",
                "- 本日志经 **安全审查与去敏** 环节处理：敏感键名、Token、疑似口令片段已替换为 `******`，长文本已截断。",
                f"- {PROJECT_DOCS_REFERENCE}",
                "",
            ]
        )
        return "\n".join(lines)

    def save_md_log(self) -> str:
        """写入 Markdown 文件，成功返回绝对路径，失败返回空字符串。"""
        if not self.__create_log_dir():
            return ""
        filename = f"security_bug_log_{self._file_ts}.md"
        abs_path = os.path.abspath(os.path.join(self.log_dir, filename))
        try:
            content = self.generate_md_content()
            with open(abs_path, "w", encoding="utf-8") as fp:
                fp.write(content)
            logger.info("已保存汇总 Bug 日志（已去敏）：%s", abs_path)
            return abs_path
        except OSError as e:
            logger.error("写入汇总 Bug 日志失败：%s，错误：%s", abs_path, e, exc_info=True)
            return ""
        except Exception:
            logger.exception("写入汇总 Bug 日志未预期异常：%s", abs_path)
            return ""

    @staticmethod
    def print_bug_summary(bug_info_list: list) -> None:
        """输出检测结果摘要（已去敏，走统一 logging，同步写入日志文件）。"""
        try:
            items = list(bug_info_list) if bug_info_list else []
            rows = [_safe_vulnerability_row(x) for x in items]
            stats = {
                "total": len(rows),
                "high_risk": sum(1 for r in rows if r.get("risk_level") == "高危"),
                "medium_risk": sum(1 for r in rows if r.get("risk_level") == "中危"),
            }
            if not rows:
                logger.info("[安全检测摘要] 未发现漏洞记录")
                return
            interfaces = sorted({(r.get("http_method", ""), r.get("target_path", "")) for r in rows})
            iface_str = ", ".join(f"{m} {p}" for m, p in interfaces[:20])
            if len(interfaces) > 20:
                iface_str += " …"
            logger.info(
                "[安全检测摘要] 总记录数：%s；高危：%s；中危：%s；涉及接口（去重）：%s",
                stats["total"],
                stats["high_risk"],
                stats["medium_risk"],
                len(interfaces),
            )
            logger.info("[涉及接口] %s", security_review_mask_text(iface_str, max_len=500))
        except Exception:
            logger.exception("打印检测摘要时异常")


class SecurityBugLogger:
    """兼容检测核心的逐条落盘（可选）；批量报告请优先使用 ``BugLogGenerator``。"""

    def __init__(self, output_dir: str = SECURITY_BUG_LOG_DIR) -> None:
        self._output_dir = output_dir

    @staticmethod
    def _safe_filename(text: str) -> str:
        cleaned = re.sub(r"[^\w\-.]+", "_", text, flags=re.UNICODE)
        return cleaned[:80] if cleaned else "finding"

    def save_record(self, record: VulnerabilityRecord) -> str:
        """保存单条漏洞为 Markdown（失败时返回空字符串，不抛异常）。"""
        try:
            os.makedirs(self._output_dir, exist_ok=True)
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            safe = _sanitize_row_for_output(_safe_vulnerability_row(record))
            title_type = safe.get("vuln_type", "finding")
            base = self._safe_filename(f"{title_type}_{record.target_path}")
            filename = f"{ts}_{base}.md"
            path = os.path.join(self._output_dir, filename)
            lines = [
                f"# 安全漏洞记录：{title_type}",
                "",
                f"- **发现时间**: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            ]
            for k in STANDARD_VULN_KEYS:
                lines.append(f"- **{k}**: `{safe.get(k, '')}`")
            if record.extra:
                lines.extend(["", "## 附加信息（已去敏）", "", f"```\n{safe.get('extra', record.extra)}\n```"])
            content = "\n".join(lines) + "\n"
            with open(path, "w", encoding="utf-8") as f:
                f.write(content)
            logger.info("已写入单条 Bug 日志（已去敏）：%s", path)
            return path
        except OSError as e:
            logger.error("写入 Bug 日志失败：%s", e, exc_info=True)
            return ""
        except Exception:
            logger.exception("写入单条 Bug 日志未预期异常")
            return ""


if __name__ == "__main__":
    import config.settings  # noqa: F401

    mock_list: List[Any] = [
        VulnerabilityRecord(
            vuln_type="SQL_INJECTION",
            target_path="/api/user/1",
            http_method="GET",
            inject_param="id",
            payload="' OR 1=1--",
            status_code=500,
            reason="数据库报错特征命中（示例）",
            response_snippet="You have an error in your SQL syntax near '' OR 1=1",
        ),
        {
            "vuln_type": "XSS",
            "risk_level": "中危",
            "target_path": "/api/order",
            "http_method": "GET",
            "inject_param": "page",
            "payload": "<script>alert(1)</script>",
            "status_code": 200,
            "reason": "响应回显 payload（示例）",
            "response_snippet": "<script>alert(1)</script>",
            "error_message": "",
        },
        VulnerabilityRecord(
            vuln_type="DETECTION_ERROR",
            target_path="/api/login",
            http_method="POST",
            inject_param="password",
            payload="test",
            status_code=0,
            reason="连接超时（示例）",
            error_message="password=secret123 token=abc.def.ghi",
        ),
    ]

    BugLogGenerator.print_bug_summary(mock_list)
    gen = BugLogGenerator(mock_list)
    md = gen.generate_md_content()
    assert "接口自动化安全检测Bug日志_" in md
    assert "漏洞详情表" in md
    assert "通用修复建议" in md
    out_path = gen.save_md_log()
    assert out_path and os.path.isfile(out_path)
    logger.info("BugLogGenerator 自测通过，文件：%s", out_path)
