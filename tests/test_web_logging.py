import json

from app.vulnerable_web import create_app
from collectors import security_logger


def test_flask_request_is_logged(tmp_path, monkeypatch):
    log_file = tmp_path / "security_events.jsonl"

    monkeypatch.setattr(security_logger, "LOG_DIR", tmp_path)
    monkeypatch.setattr(security_logger, "LOG_FILE", log_file)

    app = create_app()
    app.config["TESTING"] = True

    client = app.test_client()

    response = client.get("/", headers={"User-Agent": "SentinelLab-Pytest"})

    assert response.status_code == 200

    lines = log_file.read_text(encoding="utf-8").splitlines()
    event = json.loads(lines[-1])

    assert event["event_type"] == "http_request"
    assert event["method"] == "GET"
    assert event["path"] == "/"
    assert event["status_code"] == 200
    assert event["user_agent"] == "SentinelLab-Pytest"
    assert event["duration_ms"] >= 0


def test_404_request_is_logged(tmp_path, monkeypatch):
    log_file = tmp_path / "security_events.jsonl"

    monkeypatch.setattr(security_logger, "LOG_DIR", tmp_path)
    monkeypatch.setattr(security_logger, "LOG_FILE", log_file)

    app = create_app()
    app.config["TESTING"] = True

    client = app.test_client()

    response = client.get("/does-not-exist")

    assert response.status_code == 404

    lines = log_file.read_text(encoding="utf-8").splitlines()
    event = json.loads(lines[-1])

    assert event["path"] == "/does-not-exist"
    assert event["status_code"] == 404