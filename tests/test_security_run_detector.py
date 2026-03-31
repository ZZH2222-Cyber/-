"""run_detector 入口与安全检测流程的 pytest 集成。"""

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


@pytest.mark.security
def test_init_all_instances_returns_tuple() -> None:
    from testcases.security.run_detector import init_all_instances

    rh, auth, det = init_all_instances(None)
    assert rh is not None and auth is not None and det is not None
    assert hasattr(det, "bug_info_list")


@pytest.mark.security
def test_run_detection_unknown_interface_returns_empty(monkeypatch) -> None:
    from testcases.security import run_detector

    monkeypatch.setattr(run_detector, "get_interface_config", lambda path: {})
    out = run_detector.run_detection(interface="/api/unknown")
    assert out == []


@pytest.mark.security
def test_run_detection_batch_empty_no_requests(monkeypatch) -> None:
    from testcases.security import run_detector

    monkeypatch.setattr(run_detector, "get_all_interfaces", lambda: [])
    out = run_detector.run_detection(interface=None)
    assert out == []
