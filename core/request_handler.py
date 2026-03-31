# core/request_handler.py
"""核心 HTTP 请求封装模块。

统一通过 ``RequestHandler`` 发起请求，与 ``config.settings`` 中的 BASE_URL、超时及
``SENSITIVE_KEYS`` 联动；日志使用标准库 ``logging``（由 ``setup_logging`` 配置，输出控制台+文件）。
禁止在本模块重复实现与 requests 无关的业务逻辑。
"""

import logging
from typing import Any, Dict, Optional, Set

import requests
from requests import Response
from requests.exceptions import RequestException

from config.settings import BASE_URL, REQUEST_TIMEOUT, SENSITIVE_KEYS

logger = logging.getLogger(__name__)

# 小写集合，用于 O(1) 脱敏键名匹配（数据源自 settings，避免与项目安全配置漂移）
_SENSITIVE_KEY_LOWER: Set[str] = {k.lower() for k in SENSITIVE_KEYS}


class RequestHandler:
    """封装 HTTP 请求：统一日志、异常、超时及请求体敏感字段脱敏。"""

    def __init__(self, base_url: str = BASE_URL, timeout: Optional[int] = None) -> None:
        """初始化请求处理器。

        参数：
            base_url: 基础 URL，默认读取 ``config.settings.BASE_URL``。
            timeout: 超时秒数；默认 ``None`` 时使用 ``REQUEST_TIMEOUT``。

        返回：
            无
        """
        # 被测服务根地址（禁止在业务代码中硬编码域名）
        self.base_url = base_url
        # 单次请求超时，与 settings 保持一致
        self.timeout = timeout if timeout is not None else REQUEST_TIMEOUT
        self.session = requests.Session()

    @staticmethod
    def _mask_sensitive(data: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        """对请求体中的敏感键做脱敏（键名不区分大小写）。"""
        if data is None:
            return None

        masked = data.copy()
        for key in list(masked.keys()):
            if str(key).lower() in _SENSITIVE_KEY_LOWER:
                masked[key] = "******"
        return masked

    def request(self, method: str, url: str, **kwargs: Any) -> Response:
        """发送 HTTP 请求；网络类错误记录日志后向上抛出，由调用方决定是否中断流程。"""
        full_url = f"{self.base_url}{url}"
        kwargs.setdefault("timeout", self.timeout)

        logger.info("Request: %s %s", method.upper(), full_url)
        logger.debug("Request params: %s", kwargs.get("params"))
        logger.debug("Request json: %s", self._mask_sensitive(kwargs.get("json")))
        logger.debug("Request data: %s", self._mask_sensitive(kwargs.get("data")))

        try:
            response = self.session.request(method, full_url, **kwargs)
            logger.info("Response status: %s", response.status_code)
            logger.debug("Response body: %s", response.text[:500])
            return response
        except RequestException as e:
            logger.error("Request failed: %s", e, exc_info=True)
            raise
        except Exception as e:
            # 非 requests 定义异常（如底层 SSL/代理问题）同样记录，避免静默失败
            logger.exception("请求发生未归类异常: %s", e)
            raise

    def get(self, url: str, params: Optional[Dict[str, Any]] = None, **kwargs: Any) -> Response:
        """发送 GET 请求。"""
        return self.request("get", url, params=params, **kwargs)

    def post(self, url: str, json: Optional[Dict[str, Any]] = None,
             data: Optional[Dict[str, Any]] = None, **kwargs: Any) -> Response:
        """发送 POST 请求（json / data 二选一或按 requests 语义）。"""
        return self.request("post", url, json=json, data=data, **kwargs)

    def put(self, url: str, json: Optional[Dict[str, Any]] = None,
            data: Optional[Dict[str, Any]] = None, **kwargs: Any) -> Response:
        """发送 PUT 请求。"""
        return self.request("put", url, json=json, data=data, **kwargs)

    def delete(self, url: str, **kwargs: Any) -> Response:
        """发送 DELETE 请求。"""
        return self.request("delete", url, **kwargs)
