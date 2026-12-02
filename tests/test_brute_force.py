import json

from detection.brute_force import detect_brute_force


def test_detects_repeated_failed_logins(tmp_path):
    log_file = tmp_path / "security_events.jsonl"

    events = [
        {
            "timestamp": f"2026-11-23T13:00:0{i}+00:00",
            "event_type": "authentication",
            "source_ip": "192.168.1.50",
            "success": False,
        }
        for i in range(5)
    ]

    with log_file.open("w", encoding="utf-8") as file:
        for event in events:
            file.write(json.dumps(event) + "\n")

    alerts = detect_brute_force(
        log_file,
        threshold=5,
        window_seconds=60,
    )

    assert len(alerts) == 1
    assert alerts[0]["alert_type"] == "brute_force"
    assert alerts[0]["source_ip"] == "192.168.1.50"
    assert alerts[0]["attempts"] == 5
    assert alerts[0]["severity"] == "high"


def test_no_alert_for_fewer_than_threshold(tmp_path):
    log_file = tmp_path / "security_events.jsonl"

    events = [
        {
            "timestamp": f"2026-11-23T13:00:0{i}+00:00",
            "event_type": "authentication",
            "source_ip": "192.168.1.50",
            "success": False,
        }
        for i in range(4)
    ]

    with log_file.open("w", encoding="utf-8") as file:
        for event in events:
            file.write(json.dumps(event) + "\n")

    alerts = detect_brute_force(log_file, threshold=5)

    assert alerts == []
