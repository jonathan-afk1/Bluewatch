
# core/alert_engine.py

from colorama import Fore, Style


def generate_alert(alert_type, event, mitre_id):
    severity = "HIGH" if alert_type == "BRUTE_FORCE" else "MEDIUM"

    print(
        f"{Fore.RED if severity == 'HIGH' else Fore.YELLOW}"
        f"[{severity}] {alert_type} detected | "
        f"User: {event.get('TargetUserName')} | "
        f"IP: {event.get('IpAddress')} | "
        f"MITRE: {mitre_id}"
        f"{Style.RESET_ALL}"
    )

    return {
        "AlertType": alert_type,
        "Severity": severity,
        "User": event.get("TargetUserName"),
        "IP": event.get("IpAddress"),
        "MITRE": mitre_id
    }
