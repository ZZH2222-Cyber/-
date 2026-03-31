# config/settings.py
"""项目配置文件，定义全局常量和日志配置。"""

import logging
import os
from pathlib import Path
from typing import List

# ==================== 路径配置 ====================

# 项目根目录（使用 os.path.dirname 两次获取上级目录）
PROJECT_ROOT: str = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# 测试数据目录
DATA_DIR: str = os.path.join(PROJECT_ROOT, "data")

# 测试报告目录
REPORT_DIR: str = os.path.join(PROJECT_ROOT, "reports")

# 日志目录
LOG_DIR: str = os.path.join(PROJECT_ROOT, "logs")

# 安全检测：Bug 日志输出目录（Markdown）
SECURITY_BUG_LOG_DIR: str = os.path.join(PROJECT_ROOT, "docs", "security_bug_log")

# 安全检测：自定义 payload 文件目录
SECURITY_PAYLOAD_DIR: str = os.path.join(PROJECT_ROOT, "testcases", "security", "payload")

# ==================== 请求配置 ====================

# 基础 URL：可通过环境变量 SECURITY_TARGET_BASE_URL 覆盖，无需改代码
BASE_URL: str = os.environ.get("SECURITY_TARGET_BASE_URL", "https://httpbin.org")

# 请求超时时间（秒）
REQUEST_TIMEOUT: int = 10

# 与 REQUEST_TIMEOUT 一致，供安全检测入口等模块按规范名称引用
TIMEOUT: int = REQUEST_TIMEOUT

# 安全检测：登录换 Token 的接口路径（须与 interface_config 中登录项 interface 字段一致）
SECURITY_LOGIN_PATH: str = "/api/login"

# ==================== 日志配置 ====================

# 日志级别
LOG_LEVEL: str = "INFO"

# 日志格式
LOG_FORMAT: str = "%(asctime)s [%(levelname)s] [%(filename)s:%(lineno)d] %(message)s"

# 日志日期格式
LOG_DATE_FORMAT: str = "%Y-%m-%d %H:%M:%S"

# 日志文件路径
LOG_FILE: str = os.path.join(LOG_DIR, "test.log")

# ==================== 安全配置 ====================

# 敏感字段列表，用于日志脱敏
SENSITIVE_KEYS: List[str] = [
    "password",
    "pwd",
    "token",
    "secret",
    "apikey",
    "api_key",
    "authorization",
    "access_token",
    "refresh_token",
]


def setup_logging() -> None:
    """配置日志系统，同时输出到控制台和文件。

    参数：
        无

    返回：
        无

    异常：
        OSError: 当无法创建日志目录或文件时抛出。
    """
    try:
        Path(LOG_DIR).mkdir(parents=True, exist_ok=True)
    except OSError as e:
        logging.error("无法创建日志目录：%s，错误：%s", LOG_DIR, e)
        raise

    root_logger = logging.getLogger()
    root_logger.setLevel(LOG_LEVEL)
    root_logger.handlers.clear()

    formatter = logging.Formatter(LOG_FORMAT, LOG_DATE_FORMAT)

    console_handler = logging.StreamHandler()
    console_handler.setLevel(LOG_LEVEL)
    console_handler.setFormatter(formatter)
    root_logger.addHandler(console_handler)

    try:
        file_handler = logging.FileHandler(LOG_FILE, encoding="utf-8")
        file_handler.setLevel(LOG_LEVEL)
        file_handler.setFormatter(formatter)
        root_logger.addHandler(file_handler)
    except OSError as e:
        logging.error("无法创建日志文件：%s，错误：%s", LOG_FILE, e)
        raise

    logging.info("日志系统初始化完成")


setup_logging()
