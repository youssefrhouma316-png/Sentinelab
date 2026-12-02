
from response.alert_manager import normalize_alert, normalize_alerts


def test_normalize_brute_force_alert():
    raw_alert = {
        "alert_type": "brute_force",
        "source_ip": "192.168.1.10",
        "attempts": 5,
        "window_seconds": 60,
        "severity": "high",
        "timestamp": "2026-11-24T10:00:00+00:00",
    }

    alert = normalize_alert(raw_alert)

    assert alert["alert_id"].startswith("ALERT-")
    assert alert["alert_type"] == "brute_force"
    assert alert["source_ip"] == "192.168.1.10"
    assert alert["severity"] == "high"
    assert alert["timestamp"] == raw_alert["timestamp"]
    assert "failed authentication" in alert["description"]
    assert alert["evidence"]["attempts"] == 5
    assert alert["evidence"]["window_seconds"] == 60


def test_normalize_alerts():
    raw_alerts = [
        {
            "alert_type": "brute_force",
            "source_ip": "192.168.1.10",
            "severity": "high",
        },
        {
            "alert_type": "reconnaissance",
            "source_ip": "192.168.1.20",
            "severity": "medium",
        },
    ]

    alerts = normalize_alerts(raw_alerts)

    assert len(alerts) == 2
    assert alerts[0]["alert_type"] == "brute_force"
    assert alerts[1]["alert_type"] == "reconnaissance"
    assert alerts[0]["alert_id"] != alerts[1]["alert_id"]


def test_normalize_empty_alert_list():
    alerts = normalize_alerts([])

    assert alerts == []
