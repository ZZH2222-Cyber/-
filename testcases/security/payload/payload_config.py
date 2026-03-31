# testcases/security/payload/payload_config.py
"""Payload 配置模块：按漏洞类型管理 SQL 注入与 XSS 检测 payload（内置 + 自定义扩展）。"""

import json
import logging
import os
import tempfile
from typing import Any, Dict, List

from config.settings import SECURITY_PAYLOAD_DIR

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# 内置 SQL 注入 payload（报错型 / 布尔盲注 / 堆叠与参数拼接等，至少 10 条）
# 字符串使用双引号或单引号包裹，内部引号已配对，避免转义错误
# ---------------------------------------------------------------------------
SQL_INJECT_PAYLOADS: List[str] = [
    # 报错型 / 经典绕过
    "' OR 1=1 -- ",
    "\" OR \"1\"=\"1",
    "' AND extractvalue(1,concat(0x7e,version(),0x7e))-- ",
    "1' AND (SELECT * FROM (SELECT COUNT(*),CONCAT(version(),FLOOR(RAND(0)*2))x FROM information_schema.tables GROUP BY x)a)-- ",
    # 布尔盲注
    "' AND 1=2 #",
    "' AND 'a'='b",
    "1 AND 1=1",
    "1 AND 1=2",
    # Union / 参数拼接与堆叠
    "' UNION SELECT NULL,NULL,NULL-- ",
    "1; DROP TABLE IF EXISTS users;-- ",
    "admin'-- ",
    "1' OR SLEEP(5)-- ",
]

# ---------------------------------------------------------------------------
# 内置 XSS payload（反射型 / HTML 实体 / 事件型等，至少 8 条）
# ---------------------------------------------------------------------------
XSS_PAYLOADS: List[str] = [
    "<script>alert('xss')</script>",
    "<img src=x onerror=alert(1)>",
    "\"><svg onload=alert(1)>",
    "&lt;script&gt;alert(1)&lt;/script&gt;",
    "<body onload=alert(1)>",
    "<input onfocus=alert(1) autofocus>",
    "<iframe src=\"javascript:alert(1)\"></iframe>",
    "'-alert(1)-'",
]


def load_custom_payload(file_path: str) -> List[str]:
    """从本地 txt 文件按行读取自定义 payload，去空行、去重。

    参数：
        file_path: txt 文件路径（绝对路径或相对当前工作目录的路径）。

    返回：
        成功为非空 payload 列表（去重保序）；文件不存在或读取失败时返回空列表。
    """
    result: List[str] = []
    expanded = os.path.expanduser(file_path)
    if not os.path.isabs(expanded):
        expanded = os.path.abspath(expanded)
    try:
        with open(expanded, encoding="utf-8") as fp:
            for line in fp:
                line = line.strip()
                if line:
                    result.append(line)
    except FileNotFoundError as e:
        logger.warning("自定义 payload 文件不存在：%s (%s)", expanded, e)
        return []
    except PermissionError as e:
        logger.warning("无权限读取自定义 payload 文件：%s (%s)", expanded, e)
        return []
    except OSError as e:
        # 涵盖 IOError 等 I/O 异常（Python 3 中 IOError 为 OSError 别名）
        logger.warning("读取自定义 payload 文件失败：%s (%s)", expanded, e)
        return []
    except UnicodeDecodeError as e:
        logger.warning("自定义 payload 文件编码错误（需 UTF-8）：%s (%s)", expanded, e)
        return []
    except Exception:
        logger.exception("读取自定义 payload 未预期异常：%s", expanded)
        return []

    seen = set()
    deduped: List[str] = []
    for item in result:
        if item not in seen:
            seen.add(item)
            deduped.append(item)
    return deduped


class PayloadConfig:
    """管理内置与自定义（目录内 JSON + 约定命名的 txt）payload。"""

    # 目录内可选的固定文件名，便于一键扩展
    _SQL_TXT_NAMES: tuple = ("sql_payloads.txt", "custom_sql.txt")
    _XSS_TXT_NAMES: tuple = ("xss_payloads.txt", "custom_xss.txt")

    def __init__(self, custom_dir: str = SECURITY_PAYLOAD_DIR) -> None:
        """初始化。

        参数：
            custom_dir: 自定义 payload 与扩展文件所在目录。
        """
        self._custom_dir = custom_dir
        self._sql_extra: List[str] = []
        self._xss_extra: List[str] = []

    def _load_txt_extras(self) -> None:
        """从 custom_dir 下约定命名的 txt 合并到额外列表。"""
        if not os.path.isdir(self._custom_dir):
            return
        for name in self._SQL_TXT_NAMES:
            path = os.path.join(self._custom_dir, name)
            if os.path.isfile(path):
                self._sql_extra.extend(load_custom_payload(path))
                logger.info("已从 txt 合并 SQL 扩展 payload：%s", path)
        for name in self._XSS_TXT_NAMES:
            path = os.path.join(self._custom_dir, name)
            if os.path.isfile(path):
                self._xss_extra.extend(load_custom_payload(path))
                logger.info("已从 txt 合并 XSS 扩展 payload：%s", path)

    def load_custom_from_directory(self) -> None:
        """扫描 custom_dir：加载 JSON（sql_inject / xss 键）及约定命名的 txt。"""
        self._sql_extra.clear()
        self._xss_extra.clear()
        if not os.path.isdir(self._custom_dir):
            logger.debug("自定义 payload 目录不存在，跳过：%s", self._custom_dir)
            return
        for name in os.listdir(self._custom_dir):
            if not name.lower().endswith(".json"):
                continue
            path = os.path.join(self._custom_dir, name)
            try:
                with open(path, encoding="utf-8") as f:
                    data: Dict[str, Any] = json.load(f)
                self._sql_extra.extend(data.get("sql_inject", []) or [])
                self._xss_extra.extend(data.get("xss", []) or [])
                logger.info("已加载自定义 JSON payload：%s", path)
            except (OSError, json.JSONDecodeError) as e:
                logger.warning("读取自定义 JSON payload 失败 %s：%s", path, e)
        self._load_txt_extras()

    def merge_sql_from_file(self, file_path: str) -> None:
        """将单个 txt 中的 payload 合并到 SQL 扩展列表。"""
        self._sql_extra.extend(load_custom_payload(file_path))

    def merge_xss_from_file(self, file_path: str) -> None:
        """将单个 txt 中的 payload 合并到 XSS 扩展列表。"""
        self._xss_extra.extend(load_custom_payload(file_path))

    def get_sql_payloads(self) -> List[str]:
        """返回 SQL 注入用 payload 列表（内置 + 自定义扩展）。"""
        return list(SQL_INJECT_PAYLOADS) + list(self._sql_extra)

    def get_xss_payloads(self) -> List[str]:
        """返回 XSS 用 payload 列表（内置 + 自定义扩展）。"""
        return list(XSS_PAYLOADS) + list(self._xss_extra)


if __name__ == "__main__":
    import config.settings  # noqa: F401  统一日志

    logger.info("内置 SQL 条数: %s", len(SQL_INJECT_PAYLOADS))
    logger.info("内置 XSS 条数: %s", len(XSS_PAYLOADS))
    assert len(SQL_INJECT_PAYLOADS) >= 10
    assert len(XSS_PAYLOADS) >= 8

    with tempfile.NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        suffix=".txt",
        delete=False,
    ) as tmp:
        tmp.write("line1\n")
        tmp.write("\n")
        tmp.write("line2\n")
        tmp.write("line1\n")
        tmp_path = tmp.name
    try:
        custom = load_custom_payload(tmp_path)
        logger.info("自定义读取结果（应去重）: %s", custom)
        assert custom == ["line1", "line2"]
        missing = load_custom_payload(os.path.join(tempfile.gettempdir(), "nonexistent_payload_xxx.txt"))
        assert missing == []
        logger.info("load_custom_payload 缺失文件测试通过: %s", missing)
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
    logger.info("payload_config 自测通过。")
