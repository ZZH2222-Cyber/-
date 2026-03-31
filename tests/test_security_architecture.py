"""安全子模块架构冒烟：导入与 dry-run 不报错。"""

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def test_import_security_package() -> None:
    from testcases.security import (
        AuthHandler,
        BugLogGenerator,
        PayloadConfig,
        SecurityBugLogger,
        SecurityDetector,
        get_all_interfaces,
        get_interface_config,
    )

    assert AuthHandler is not None
    assert SecurityDetector is not None
    assert get_all_interfaces is not None
    assert get_interface_config is not None
    assert PayloadConfig is not None
    assert SecurityBugLogger is not None
    assert BugLogGenerator is not None


def test_run_detection_unknown_interface() -> None:
    from testcases.security import run_detector

    result = run_detector.run_detection(interface="/__not_in_target__")
    assert result == []
