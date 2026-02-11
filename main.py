# main.py

from core.evtx_parser import parse_evtx
from detections.brute_force import detect_brute_force
from detections.powershell_detection import detect_powershell_abuse
from detections.privilege_escalation import detect_privilege_escalation
from reports.report_generator import generate_csv_report
from config import SECURITY_LOG_PATH


def main():
    print("MiniSOC Detection Engine Starting...\n")

    events = parse_evtx(SECURITY_LOG_PATH)

    all_alerts = []

    all_alerts.extend(detect_brute_force(events))
    all_alerts.extend(detect_powershell_abuse(events))
    all_alerts.extend(detect_privilege_escalation(events))

    generate_csv_report(all_alerts)


if __name__ == "__main__":
    main()
