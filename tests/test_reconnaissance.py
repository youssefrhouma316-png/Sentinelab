
import json
from datetime import datetime, timedelta, timezone

from detection.reconnaissance import detect_reconnaissance


def write_events(file_path, events):
    with file_path.open("w", encoding="utf-8") as file:
        for event in events:
            file.write(json.dumps(event) + "\n")


def make_http_event(timestamp, path, source_ip="192.168.1.10"):
    return {
        "timestamp": timestamp.isoformat(),
        "event_type": "http_request",
        "method": "GET",
        "path": path,
        "status_code": 200,
        "source_ip": source_ip,
        "user_agent": "pytest",
        "duration_ms": 1.0,
    }


def test_detects_reconnaissance(tmp_path):
    log_file = tmp_path / "events.jsonl"
    base_time = datetime.now(timezone.utc)

    paths = [
        "/admin",
        "/backup",
        "/config",
        "/.env",
        "/database",
        "/secret",
        "/phpmyadmin",
        "/wp-admin",
        "/test",
        "/private",
    ]

    events = [
        make_http_event(
            base_time + timedelta(seconds=i),
            path,
        )
        for i, path in enumerate(paths)
    ]

    write_events(log_file, events)

    alerts = detect_reconnaissance(
        log_file,
        threshold=10,
        window_seconds=60,
    )

    assert len(alerts) == 1
    assert alerts[0]["alert_type"] == "reconnaissance"
    assert alerts[0]["source_ip"] == "192.168.1.10"
    assert alerts[0]["unique_paths"] == 10


def test_no_alert_below_threshold(tmp_path):
    log_file = tmp_path / "events.jsonl"
    base_time = datetime.now(timezone.utc)

    paths = [
        "/admin",
        "/backup",
        "/config",
        "/.env",
        "/database",
        "/secret",
        "/test",
        "/private",
        "/login",
    ]

    events = [
        make_http_event(
            base_time + timedelta(seconds=i),
            path,
        )
        for i, path in enumerate(paths)
    ]

    write_events(log_file, events)

    alerts = detect_reconnaissance(
        log_file,
        threshold=10,
        window_seconds=60,
    )

    assert alerts == []
