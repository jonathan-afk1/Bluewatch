# detections/powershell_detection.py

from config import MITRE_MAPPING
from core.alert_engine import generate_alert


SUSPICIOUS_KEYWORDS = [
    "EncodedCommand",
    "IEX",
    "DownloadString",
    "Base64"
]


def detect_powershell_abuse(events):
    alerts = []

    for event in events:
        if event["EventID"] == "4104":  # PowerShell script block logging
            command = event.get("CommandLine")
            if command:
                for keyword in SUSPICIOUS_KEYWORDS:
                    if keyword.lower() in command.lower():
                        alert = generate_alert(
                            "POWERSHELL_ABUSE",
                            event,
                            MITRE_MAPPING["POWERSHELL_ABUSE"]
                        )
                        alerts.append(alert)

    return alerts
