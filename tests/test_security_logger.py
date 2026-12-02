import json

from collectors import security_logger


def test_log_http_event_writes_json(tmp_path, monkeypatch):
    log_file = tmp_path / "security_events.jsonl"

    monkeypatch.setattr(security_logger, "LOG_DIR", tmp_path)
    monkeypatch.setattr(security_logger, "LOG_FILE", log_file)

    event = security_logger.log_http_event(
        method="GET",
        path="/test",
        status_code=200,
        source_ip="127.0.0.1",
        user_agent="pytest",
        duration_ms=10.5,
    )

    lines = log_file.read_text(encoding="utf-8").splitlines()
    saved_event = json.loads(lines[0])

    assert len(lines) == 1
    assert saved_event["event_type"] == "http_request"
    assert saved_event["method"] == "GET"
    assert saved_event["path"] == "/test"
    assert saved_event["status_code"] == 200
    assert saved_event["source_ip"] == "127.0.0.1"
    assert saved_event["user_agent"] == "pytest"
    assert saved_event["duration_ms"] == 10.5
    assert "timestamp" in saved_event

    assert event["path"] == "/test"