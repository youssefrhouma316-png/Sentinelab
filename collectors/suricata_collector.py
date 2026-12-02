import json
from pathlib import Path


SUPPORTED_EVENT_TYPES = {"alert", "dns", "http", "flow"}


def normalize_suricata_event(event):
    """
    Normalize a Suricata EVE event into SentinelLab's network event format.

    Unsupported or invalid events return None.
    """

    if not isinstance(event, dict):
        return None

    event_type = event.get("event_type")

    if event_type not in SUPPORTED_EVENT_TYPES:
        return None

    timestamp = event.get("timestamp")

    if not isinstance(timestamp, str) or not timestamp:
        return None

    normalized = {
        "timestamp": timestamp,
        "event_type": f"suricata_{event_type}",
        "source_ip": event.get("src_ip"),
        "source_port": event.get("src_port"),
        "destination_ip": event.get("dest_ip"),
        "destination_port": event.get("dest_port"),
        "protocol": event.get("proto"),
        "flow_id": event.get("flow_id"),
        "interface": event.get("in_iface"),
    }

    if event_type == "alert":
        alert = event.get("alert", {})

        normalized["alert"] = {
            "signature": alert.get("signature"),
            "signature_id": alert.get("signature_id"),
            "category": alert.get("category"),
            "severity": alert.get("severity"),
            "action": alert.get("action"),
        }

    elif event_type == "dns":
        normalized["dns"] = event.get("dns", {})

    elif event_type == "http":
        http = event.get("http", {})

        normalized["http"] = {
            "hostname": http.get("hostname"),
            "url": http.get("url"),
            "method": http.get("http_method"),
            "status": http.get("status"),
        }

    elif event_type == "flow":
        flow = event.get("flow", {})

        normalized["flow"] = {
            "state": flow.get("state"),
            "reason": flow.get("reason"),
            "bytes_toserver": flow.get("bytes_toserver"),
            "bytes_toclient": flow.get("bytes_toclient"),
            "pkts_toserver": flow.get("pkts_toserver"),
            "pkts_toclient": flow.get("pkts_toclient"),
        }

    return normalized


def read_suricata_events(eve_file):
    """
    Read and normalize supported events from Suricata's EVE JSONL file.

    Invalid JSON lines and unsupported events are skipped.
    The original EVE file is never modified.
    """

    eve_file = Path(eve_file)

    if not eve_file.exists():
        return []

    normalized_events = []

    with eve_file.open("r", encoding="utf-8") as file:
        for line in file:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue

            normalized = normalize_suricata_event(event)

            if normalized is not None:
                normalized_events.append(normalized)

    return normalized_events


class SuricataEVEReader:
    """
    Incrementally read new Suricata EVE JSONL events.

    The reader tracks its position in memory. Create one reader instance
    and reuse it across calls to read_new_events().
    """

    def __init__(self, eve_file, start_at_end=False):
        self.eve_file = Path(eve_file)
        self.offset = 0
        self.file_identity = None
        self.start_at_end = start_at_end

    def read_new_events(self):
        if not self.eve_file.exists():
            return []

        normalized_events = []

        try:
            with self.eve_file.open("rb") as file:
                file_stat = __import__("os").fstat(file.fileno())

                identity = (
                    file_stat.st_dev,
                    file_stat.st_ino,
                )

                # Detect file replacement or log rotation.
                if self.file_identity != identity:
                    if self.file_identity is None and self.start_at_end:
                        self.offset = file_stat.st_size
                    else:
                        self.offset = 0

                    self.file_identity = identity

                # Detect truncation.
                elif file_stat.st_size < self.offset:
                    self.offset = 0

                file.seek(self.offset)
                data = file.read()

                consumed = 0

                for line in data.splitlines(keepends=True):
                    # Keep incomplete trailing lines for the next read.
                    if not line.endswith(b"\n"):
                        break

                    consumed += len(line)

                    try:
                        event = json.loads(line.decode("utf-8"))
                    except (json.JSONDecodeError, UnicodeDecodeError):
                        continue

                    normalized = normalize_suricata_event(event)

                    if normalized is not None:
                        normalized_events.append(normalized)

                self.offset += consumed

        except OSError:
            return []

        return normalized_events
