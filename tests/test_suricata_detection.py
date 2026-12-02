from detection.suricata import detect_suricata_alerts


class FakeReader:
    def __init__(self, events):
        self.events = events

    def read_new_events(self):
        return self.events


def test_detect_suricata_alert():
    event = {
        "event_type": "suricata_alert",
        "timestamp": "2026-11-25T10:00:00+0100",
        "source_ip": "192.168.1.50",
        "destination_ip": "192.168.1.100",
        "destination_port": 80,
        "protocol": "TCP",
        "flow_id": 12345,
        "alert": {
            "signature": "ET SCAN Possible Nmap Scan",
            "signature_id": 2009358,
            "category": "Attempted Information Leak",
            "severity": 2,
            "action": "allowed",
        },
    }

    alerts = detect_suricata_alerts(FakeReader([event]))

    assert len(alerts) == 1

    alert = alerts[0]

    assert alert["alert_type"] == "suricata_alert"
    assert alert["source_ip"] == "192.168.1.50"
    assert alert["severity"] == "medium"
    assert alert["signature"] == "ET SCAN Possible Nmap Scan"
    assert alert["signature_id"] == 2009358
    assert alert["destination_ip"] == "192.168.1.100"


def test_suricata_severity_mapping():
    severities = [1, 2, 3]

    expected = ["high", "medium", "low"]

    for severity, expected_severity in zip(severities, expected):
        event = {
            "event_type": "suricata_alert",
            "timestamp": "2026-11-25T10:00:00+0100",
            "source_ip": "192.168.1.50",
            "alert": {
                "signature": "Test signature",
                "severity": severity,
            },
        }

        alerts = detect_suricata_alerts(FakeReader([event]))

        assert alerts[0]["severity"] == expected_severity


def test_suricata_string_severity_mapping():
    event = {
        "event_type": "suricata_alert",
        "timestamp": "2026-11-25T10:00:00+0100",
        "source_ip": "192.168.1.50",
        "alert": {
            "signature": "Test signature",
            "severity": "1",
        },
    }

    alerts = detect_suricata_alerts(FakeReader([event]))

    assert alerts[0]["severity"] == "high"


def test_suricata_ignores_non_alert_events():
    events = [
        {
            "event_type": "suricata_dns",
            "source_ip": "192.168.1.50",
        },
        {
            "event_type": "suricata_http",
            "source_ip": "192.168.1.50",
        },
    ]

    alerts = detect_suricata_alerts(FakeReader(events))

    assert alerts == []


def test_suricata_ignores_invalid_alerts():
    events = [
        {
            "event_type": "suricata_alert",
            "alert": None,
        },
        {
            "event_type": "suricata_alert",
            "alert": {},
        },
    ]

    alerts = detect_suricata_alerts(FakeReader(events))

    assert alerts == []


def test_suricata_returns_empty_list_without_events():
    alerts = detect_suricata_alerts(FakeReader([]))

    assert alerts == []
