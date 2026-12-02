def _map_suricata_severity(value):
    """
    Convert Suricata numeric severity into SentinelLab severity.
    Suricata: 1 = high, 2 = medium, 3 = low.
    """

    severity_map = {
        1: "high",
        2: "medium",
        3: "low",
        "1": "high",
        "2": "medium",
        "3": "low",
    }

    return severity_map.get(value, "medium")


def detect_suricata_alerts(reader):
    """
    Convert newly collected Suricata IDS alerts into raw SentinelLab alerts.
    """

    events = reader.read_new_events()
    raw_alerts = []

    for event in events:
        if not isinstance(event, dict):
            continue

        if event.get("event_type") != "suricata_alert":
            continue

        alert = event.get("alert")

        if not isinstance(alert, dict):
            continue

        if not alert.get("signature") and not alert.get("signature_id"):
            continue

        raw_alerts.append({
            "alert_type": "suricata_alert",
            "source_ip": event.get("source_ip") or "unknown",
            "severity": _map_suricata_severity(
                alert.get("severity")
            ),
            "timestamp": event.get("timestamp"),
            "signature": alert.get("signature"),
            "signature_id": alert.get("signature_id"),
            "category": alert.get("category"),
            "action": alert.get("action"),
            "destination_ip": event.get("destination_ip"),
            "destination_port": event.get("destination_port"),
            "protocol": event.get("protocol"),
            "flow_id": event.get("flow_id"),
        })

    return raw_alerts
