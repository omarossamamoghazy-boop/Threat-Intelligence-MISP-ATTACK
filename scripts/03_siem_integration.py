#!/usr/bin/env python3
"""
03_siem_integration.py - MISP -> SIEM integration + log matching (Project 2).
1. Exports all to_ids IOCs from MISP as a SIEM-ready lookup CSV (threat_intel.csv),
   the same file a Splunk/QRadar lookup or a Suricata/Wazuh CDB list would consume.
2. Scans a set of SIEM log files for any line containing a known IOC and writes
   ioc_matches.json - demonstrating "analyse network logs for any matching IOCs".

    python 03_siem_integration.py https://localhost:8443 <API_KEY> <logfile> [<logfile> ...]
"""
import sys, csv, json, os, re, time, urllib3
urllib3.disable_warnings()
from pymisp import PyMISP

URL, KEY = sys.argv[1], sys.argv[2]
logfiles = sys.argv[3:]
misp = PyMISP(URL, KEY, ssl=False)
os.makedirs("out", exist_ok=True)

# 1) export IOC lookup
attrs = misp.search(controller='attributes', to_ids=True, pythonify=True)
rows = []
for a in attrs:
    for v in str(a.value).split('|'):
        rows.append({"ioc": v, "type": a.type, "event_id": a.event_id, "category": a.category, "comment": a.comment or ""})
with open("out/threat_intel.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=["ioc", "type", "event_id", "category", "comment"]); w.writeheader(); w.writerows(rows)
print(f"[+] exported {len(rows)} IOCs -> out/threat_intel.csv  (SIEM lookup)")

# 2) match against logs
# only match "interesting" IOC types to avoid noise from short values
match_vals = {r["ioc"]: r for r in rows if r["type"] in
              ("domain", "ip-dst", "ip-src", "url", "hostname", "md5", "sha256", "filename", "user-agent")
              and len(r["ioc"]) >= 6}
matches = []
for lf in logfiles:
    if not os.path.isfile(lf): 
        print("   (skip, not found:", lf, ")"); continue
    with open(lf, encoding="utf-8", errors="replace") as fh:
        for n, line in enumerate(fh, 1):
            for ioc, meta in match_vals.items():
                if ioc in line:
                    matches.append({"hit_time": time.strftime("%Y-%m-%dT%H:%M:%S"),
                                    "logfile": os.path.basename(lf), "line_no": n,
                                    "ioc": ioc, "ioc_type": meta["type"], "misp_event": meta["event_id"],
                                    "comment": meta["comment"], "log_excerpt": line.strip()[:160]})
with open("out/ioc_matches.json", "w") as f:
    json.dump(matches, f, indent=2)
print(f"[+] {len(matches)} IOC match(es) in logs -> out/ioc_matches.json")
seen=set()
for m in matches:
    k=(m['ioc'],m['logfile'])
    if k in seen: continue
    seen.add(k)
    print(f"    [MATCH] {m['ioc']:42s} in {m['logfile']} (MISP event {m['misp_event']}, {m['ioc_type']})")
