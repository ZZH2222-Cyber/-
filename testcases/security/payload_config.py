# testcases/security/payload_config.py
"""兼容入口：实际实现位于 testcases.security.payload.payload_config。"""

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
