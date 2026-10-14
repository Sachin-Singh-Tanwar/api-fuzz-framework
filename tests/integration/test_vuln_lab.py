import importlib.util
import pathlib
import sys

from fastapi.testclient import TestClient

# vuln-lab folder mein hyphen ho sakta hai, isliye main.py ko direct load karna reliable hai.
_lab_root = pathlib.Path(__file__).resolve().parents[2] / "labs"
for _candidate in ("vuln-lab", "vuln_lab"):
    _main_path = _lab_root / _candidate / "main.py"
    if _main_path.exists():
        _spec = importlib.util.spec_from_file_location("vuln_lab_main", _main_path)
        _module = importlib.util.module_from_spec(_spec)
        assert _spec is not None and _spec.loader is not None
        sys.modules[_spec.name] = _module
        _spec.loader.exec_module(_module)
        app = _module.app
        break
else:
    raise ModuleNotFoundError("Could not find the vuln lab app entrypoint")
# vuln-lab folder ke naam me hyphen hai, isliye path manually jodte hain
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "labs" / "vuln-lab"))
from main import app  # noqa: E402

client = TestClient(app, raise_server_exceptions=False)
ALICE = {"Authorization": "Bearer tok-1"}


def test_health_is_ok():
    assert client.get("/health").status_code == 200


def test_me_requires_token():
    assert client.get("/me").status_code == 401


def test_b02_admin_stats_open_without_auth():
    assert client.get("/admin/stats").status_code == 200


def test_b01_alice_can_read_bobs_profile():
    r = client.get("/users/2/profile", headers=ALICE)
    assert r.status_code == 200 and r.json()["username"] == "bob"


def test_b06_password_hash_leaks():
    r = client.get("/users/1", headers=ALICE)
    assert "password_hash" in r.json()


def test_b04_search_crashes_and_leaks_trace():
    r = client.get("/search", params={"q": "'"})
    assert r.status_code == 500 and "trace" in r.json()