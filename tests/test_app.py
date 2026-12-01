import pytest
import app as module
from phishguard.features import normalize_url, extract_features
from phishguard.detector import analyze

def test_normalization():
    assert normalize_url("example.com") == "https://example.com"
    assert normalize_url("http://example.com") == "http://example.com"
    with pytest.raises(ValueError):
        normalize_url("file:///etc/passwd")

def test_features():
    item = extract_features("http://verify.example.com/login")
    assert item["uses_https"] == 0
    assert item["suspicious_terms"] >= 2

def test_detector():
    result = analyze("https://example.com")
    assert result["method"] in ("heuristic", "machine_learning")
    assert 0 <= result["risk_score"] <= 100

@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("VERCEL", raising=False)
    monkeypatch.setattr(module, "DB_PATH", tmp_path / "test.sqlite3")
    return module.create_app({"TESTING": True, "SECRET_KEY": "test-key"}).test_client()

def csrf(client):
    with client.session_transaction() as s:
        return s["csrf_token"]

def test_scan(client):
    assert client.get("/").status_code == 200
    result = client.post("/scan", data={"url": "https://example.com", "csrf_token": csrf(client)})
    assert result.status_code == 200
    assert b"SCAN RESULT" in result.data

def test_csrf(client):
    assert client.post("/scan", data={"url": "example.com"}).status_code == 400

def test_registration_login_history(client):
    client.get("/")
    result = client.post("/register", data={
        "username": "student", "password": "strong-password-123",
        "csrf_token": csrf(client)}, follow_redirects=True)
    assert b"Account created" in result.data
    login = client.post("/login", data={
        "username": "student", "password": "strong-password-123",
        "csrf_token": csrf(client)}, follow_redirects=True)
    assert login.status_code == 200
    client.post("/scan", data={"url": "https://example.com", "csrf_token": csrf(client)})
    assert b"example.com" in client.get("/history").data
