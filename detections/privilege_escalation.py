# detections/privilege_escalation.py

from config import MITRE_MAPPING
from core.alert_engine import generate_alert


SUSPICIOUS_ACCOUNTS = ["Administrator", "admin"]


def detect_privilege_escalation(events):
    alerts = []

    for event in events:
        if event["EventID"] == "4672":

            user = event.get("TargetUserName")

            # Ignore system noise
            if user and user not in ["SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE"]:

                alert = generate_alert(
                    "PRIV_ESC",
                    event,
                    MITRE_MAPPING["PRIV_ESC"]
                )
                alerts.append(alert)

    return alerts
