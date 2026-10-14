import pathlib
import sys

from fastapi.testclient import TestClient

# vuln-lab folder ke naam me hyphen hai, isliye path manually jodte hain
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "labs" / "vuln-lab"))
from main import app  # type: ignore[import-not-found]  # noqa: E402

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