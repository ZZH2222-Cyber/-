# testcases/security/interface_config.py
"""接口配置模块：管理自研 Flask 后端待检测接口定义与查询（与检测逻辑解耦）。"""

import copy
import logging
from typing import Any, Dict, List

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# 待检测接口清单（与原项目自研 Flask 后端约定一致，共 3 个）
# 键名固定：interface / method / need_auth / param_type / default_data
# ---------------------------------------------------------------------------
TARGET_INTERFACES: List[Dict[str, Any]] = [
    {
        # 登录：JSON 体提交账号密码，无需 Bearer
        "interface": "/api/login",
        "method": "POST",
        "need_auth": False,
        "param_type": "JSON",
        "default_data": {
            "username": "admin",
            "password": "123456",
        },
    },
    {
        # 用户信息：路径参数用户 id，需 Bearer
        "interface": "/api/user/<int:id>",
        "method": "GET",
        "need_auth": True,
        "param_type": "path",
        "default_data": {
            "id": 1,
        },
    },
    {
        # 订单列表：查询参数分页，需 Bearer
        "interface": "/api/order",
        "method": "GET",
        "need_auth": True,
        "param_type": "query",
        "default_data": {
            "page": 1,
            "size": 10,
        },
    },
]


def get_interface_config(interface: str) -> Dict[str, Any]:
    """按接口路径（含 Flask 风格占位符）查询单条配置。

    参数：
        interface: 与 TARGET_INTERFACES 中 ``interface`` 字段完全一致的字符串。

    返回：
        匹配到的配置字典；未匹配或异常时返回空字典（不中断调用方）。
    """
    try:
        for item in TARGET_INTERFACES:
            if item.get("interface") == interface:
                return copy.deepcopy(item)
        logger.debug("未找到接口配置：%s", interface)
        return {}
    except Exception as e:
        logger.exception("查询接口配置异常（已返回空字典）：interface=%s err=%s", interface, e)
        return {}


def get_all_interfaces() -> List[Dict[str, Any]]:
    """返回全部接口配置的深拷贝，避免调用方修改全局常量。"""
    try:
        return copy.deepcopy(TARGET_INTERFACES)
    except Exception as e:
        logger.exception("获取全部接口配置失败（已返回空列表）：%s", e)
        return []


if __name__ == "__main__":
    import config.settings  # noqa: F401  触发项目统一 setup_logging

    login_cfg = get_interface_config("/api/login")
    assert login_cfg.get("method") == "POST"
    assert login_cfg.get("need_auth") is False
    assert login_cfg.get("param_type") == "JSON"
    logger.info("get_interface_config(/api/login): %s", login_cfg)

    missing = get_interface_config("/api/not_exist")
    assert missing == {}
    logger.info("get_interface_config(不存在): %s", missing)

    all_copy = get_all_interfaces()
    assert len(all_copy) == 3
    all_copy[0]["method"] = "PATCH"
    assert TARGET_INTERFACES[0]["method"] == "POST"
    logger.info("get_all_interfaces 深拷贝校验通过，条数: %s", len(all_copy))

    logger.info("interface_config 自测通过。")
