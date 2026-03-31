"""安全渗透检测子模块：SQL 注入、XSS 等。

对外可从本包导入核心类，供 pytest 或 CI 调用。
"""

from testcases.security.auth_handler import AuthHandler, AuthManager
from testcases.security.bug_logger import BugLogGenerator, SecurityBugLogger
from testcases.security.detector_core import SecurityDetector
from testcases.security.interface_config import (
    TARGET_INTERFACES,
    get_all_interfaces,
    get_interface_config,
)
from testcases.security.payload_config import PayloadConfig

__all__ = [
    "AuthHandler",
    "AuthManager",
    "BugLogGenerator",
    "SecurityBugLogger",
    "SecurityDetector",
    "PayloadConfig",
    "TARGET_INTERFACES",
    "get_all_interfaces",
    "get_interface_config",
]
