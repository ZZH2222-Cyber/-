"""自定义 payload 目录及 Payload 配置实现。"""

from testcases.security.payload.payload_config import (
    PayloadConfig,
    SQL_INJECT_PAYLOADS,
    XSS_PAYLOADS,
    load_custom_payload,
)

__all__ = [
    "PayloadConfig",
    "SQL_INJECT_PAYLOADS",
    "XSS_PAYLOADS",
    "load_custom_payload",
]
