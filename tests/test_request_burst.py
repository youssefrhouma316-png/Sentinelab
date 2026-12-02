import json
from datetime import datetime, timedelta, timezone

from detection.request_burst import detect_request_burst


def write_events(file_path, events):
    with file_path.open("w", encoding="utf-8") as file:
        for event in events:
            file.write(json.dumps(event) + "\n")


def make_http_event(timestamp, source_ip="192.168.1.10"):
    return {
        "timestamp": timestamp.isoformat(),
        "event_type": "http_request",
        "method": "GET",
        "path": "/",
        "status_code": 200,
        "source_ip": source_ip,
        "user_agent": "pytest",
        "duration_ms": 1.0,
    }


def test_detects_request_burst(tmp_path):
    log_file = tmp_path / "events.jsonl"

    base_time = datetime.now(timezone.utc)

    events = [
        make_http_event(base_time + timedelta(milliseconds=i * 100))
        for i in range(30)
    ]

    write_events(log_file, events)

    alerts = detect_request_burst(
        log_file,
        threshold=30,
        window_seconds=10,
    )

    assert len(alerts) == 1
    assert alerts[0]["alert_type"] == "request_burst"
    assert alerts[0]["source_ip"] == "192.168.1.10"
    assert alerts[0]["requests"] == 30
    assert alerts[0]["severity"] == "medium"


def test_no_alert_below_threshold(tmp_path):
    log_file = tmp_path / "events.jsonl"

    base_time = datetime.now(timezone.utc)

    events = [
        make_http_event(base_time + timedelta(milliseconds=i * 100))
        for i in range(29)
    ]

    write_events(log_file, events)

    alerts = detect_request_burst(
        log_file,
        threshold=30,
        window_seconds=10,
    )

    assert alerts == []
