#!/usr/bin/env python3
"""
02_ioc_alerting.py - automated alerting on critical IOCs (Project 2).
Polls MISP for attributes tagged ioc:critical on published events and raises an
alert record for each (this is the "configure automated alerts for critical IOCs"
deliverable). In production this runs on a cron / MISP background worker; here it
writes alerts to alerts/critical_ioc_alerts.json and prints them.

    python 02_ioc_alerting.py https://localhost:8443 <API_KEY>
"""
import sys, json, os, time, urllib3
urllib3.disable_warnings()
from pymisp import PyMISP

URL, KEY = sys.argv[1], sys.argv[2]
misp = PyMISP(URL, KEY, ssl=False)
os.makedirs("alerts", exist_ok=True)

res = misp.search(controller='attributes', tags=['ioc:critical'], to_ids=True, pythonify=True)
alerts = []
for a in res:
    alerts.append({
        "alert_time": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "severity": "CRITICAL",
        "ioc_type": a.type,
        "ioc_value": a.value,
        "event_id": a.event_id,
        "comment": a.comment,
        "action": "Block at perimeter + hunt in SIEM (see 03_siem_integration.py)"
    })
with open("alerts/critical_ioc_alerts.json", "w") as f:
    json.dump(alerts, f, indent=2)
print(f"[+] {len(alerts)} CRITICAL IOC alert(s) raised -> alerts/critical_ioc_alerts.json")
for al in alerts:
    print(f"    [CRITICAL] {al['ioc_type']:14s} {al['ioc_value']:50s} (event {al['event_id']})")
