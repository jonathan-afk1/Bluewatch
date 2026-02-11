# detections/brute_force.py

from collections import defaultdict
from config import BRUTE_FORCE_THRESHOLD, MITRE_MAPPING
from core.alert_engine import generate_alert


def detect_brute_force(events):
    failed_logins = defaultdict(int)
    alerts = []

    for event in events:
        if event["EventID"] == "4625":  # Failed login
            ip = event.get("IpAddress")
            if ip:
                failed_logins[ip] += 1

                if failed_logins[ip] >= BRUTE_FORCE_THRESHOLD:
                    alert = generate_alert(
                        "BRUTE_FORCE",
                        event,
                        MITRE_MAPPING["BRUTE_FORCE"]
                    )
                    alerts.append(alert)

    return alerts
