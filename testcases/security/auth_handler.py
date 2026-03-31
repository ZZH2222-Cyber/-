# testcases/security/auth_handler.py
"""认证处理模块：获取/缓存 Bearer Token，生成请求头。"""

import logging
import time
from typing import Any, Dict, Optional

from requests.exceptions import RequestException

from config.settings import SECURITY_LOGIN_PATH
from core.request_handler import RequestHandler

logger = logging.getLogger(__name__)


class AuthHandler:
    """负责登录或刷新 Token，并向检测流程提供 Authorization 头。"""

    def __init__(
        self,
        request_handler: RequestHandler,
        login_path: str = SECURITY_LOGIN_PATH,
        username: Optional[str] = None,
        password: Optional[str] = None,
        token_field: str = "access_token",
    ) -> None:
        """初始化认证处理器。

        参数：
            request_handler: 与原项目一致的请求封装。
            login_path: 登录接口相对路径（用于获取 Token）。
            username: 登录用户名（无认证场景可留空）。
            password: 登录密码。
            token_field: 响应 JSON 中表示 access token 的字段名。
        """
        self._request_handler = request_handler
        self._login_path = login_path
        self._username = username
        self._password = password
        self._token_field = token_field
        self._cached_token: Optional[str] = None
        self._token_expires_at: float = 0.0

    def clear_cache(self) -> None:
        """清除已缓存的 Token。"""
        self._cached_token = None
        self._token_expires_at = 0.0

    def get_token(self, force_refresh: bool = False) -> Optional[str]:
        """获取 Bearer Token（与 fetch_bearer_token 等价，供入口模块按规范调用）。"""
        return self.fetch_bearer_token(force_refresh=force_refresh)

    def fetch_bearer_token(self, force_refresh: bool = False) -> Optional[str]:
        """调用登录接口获取 Bearer Token（简单内存缓存）。

        参数：
            force_refresh: 是否强制重新登录。

        返回：
            Token 字符串；未配置账号或请求失败时返回 None。
        """
        if not force_refresh and self._cached_token and time.time() < self._token_expires_at:
            return self._cached_token
        if not self._username or not self._password:
            logger.debug("未配置用户名/密码，跳过自动登录")
            return None
        body: Dict[str, Any] = {
            "username": self._username,
            "password": self._password,
        }
        try:
            resp = self._request_handler.post(self._login_path, json=body)
            resp.raise_for_status()
            data = resp.json()
            token = data.get(self._token_field) or data.get("token")
            if not token:
                logger.error("登录响应中未找到字段：%s", self._token_field)
                return None
            self._cached_token = str(token)
            # 默认缓存 50 分钟；若响应含 expires_in（秒）可再细化
            ttl = float(data.get("expires_in", 3000))
            self._token_expires_at = time.time() + min(ttl, 3000)
            logger.info("已获取 Bearer Token（已脱敏日志由 RequestHandler 处理）")
            return self._cached_token
        except RequestException as e:
            logger.error("登录获取 Token 失败：%s", e, exc_info=True)
            return None
        except (ValueError, TypeError, KeyError) as e:
            # JSON 解析失败或响应结构异常时不中断上层检测流程
            logger.error("解析登录响应失败：%s", e, exc_info=True)
            return None
        except Exception as e:
            logger.error("登录流程未预期异常：%s", e, exc_info=True)
            return None

    def build_auth_headers(self, force_refresh: bool = False) -> Dict[str, str]:
        """生成带 Authorization 的请求头；无 Token 时返回空字典。

        参数：
            force_refresh: 是否强制刷新 Token。

        返回：
            例如 {"Authorization": "Bearer xxx"} 或 {}。
        """
        token = self.fetch_bearer_token(force_refresh=force_refresh)
        if not token:
            return {}
        return {"Authorization": f"Bearer {token}"}


# 规范命名别名（与需求文档中的 AuthManager 一致）
AuthManager = AuthHandler
