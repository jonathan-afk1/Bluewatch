# core/evtx_parser.py

import xml.etree.ElementTree as ET
from Evtx.Evtx import Evtx


def parse_evtx(file_path):
    events = []
    counter = 0

    print("[*] Parsing EVTX file...")

    with Evtx(file_path) as log:
        for record in log.records():
            counter += 1

            if counter % 1000 == 0:
                print(f"[*] Processed {counter} events...")

            try:
                xml = record.xml()
                root = ET.fromstring(xml)

                event_data = {
                    "EventID": None,
                    "TimeCreated": None,
                    "IpAddress": None,
                    "TargetUserName": None,
                    "CommandLine": None
                }

                for elem in root.iter():
                    if "EventID" in elem.tag:
                        event_data["EventID"] = elem.text

                    if "TimeCreated" in elem.tag:
                        event_data["TimeCreated"] = elem.attrib.get("SystemTime")

                    if "Data" in elem.tag:
                        name = elem.attrib.get("Name")
                        if name == "IpAddress":
                            event_data["IpAddress"] = elem.text
                        if name == "TargetUserName":
                            event_data["TargetUserName"] = elem.text
                        if name == "CommandLine":
                            event_data["CommandLine"] = elem.text

                events.append(event_data)

            except Exception:
                continue

    print(f"[+] Finished parsing {counter} events.")
    return events
