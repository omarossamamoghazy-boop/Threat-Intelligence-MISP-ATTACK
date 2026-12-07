# Technical Report — Threat Intelligence & Response with MISP and MITRE ATT&CK

**Student:** Omar Osama Moghazi  
**Instructor:** Abdelrahman Raslan  
**Code:** SOC-WE-EV-2026

**Project:** SOC Diploma — Project 2
**Environment:** MISP 2.5.53 (Docker) on Windows 11 (AMD Ryzen 5 7535HS, 16 GB RAM)
**Date:** 2026-12-07 · **Classification:** Training / threat-intelligence engineering

---

## 1. Executive summary

We stood up a working **Threat Intelligence Platform (TIP)** on **MISP 2.5.53**, populated it
with structured threat intelligence for two real-world use cases, tagged every event with the
**MITRE ATT&CK** galaxy, automated **critical-IOC alerting**, and closed the loop by exporting
the IOCs to a SIEM feed and **matching them against Project 1's real detection logs**. Response
**playbooks** map each use case to ATT&CK techniques.

Everything below was produced by operating a live MISP instance over its API (PyMISP) — not by
mock-ups. Evidence screenshots are in `screenshots/`, raw outputs in `scripts/alerts/` and
`scripts/out/`.

**Result:** 2 published events, 16 IOCs, the MITRE ATT&CK galaxy attached as real clusters,
4 automated critical-IOC alerts, 15 IOCs exported to a SIEM lookup, and **36 IOC matches in
Project 1's live Suricata/C2 logs** — a complete intelligence → detection cycle.

---

## 2. Platform deployment

MISP is deployed from the official `misp/misp-docker` images (`misp/misp-docker/misp-core`,
`misp-modules`, MariaDB, Redis, nginx). Access: `https://localhost:7443`
(admin `admin@soc-lab.local`). The API key is stored in `misp/.env` (`ADMIN_KEY`).

> **Port note (documented).** The intended port 8443 was held by a stale Docker port
> reservation from the Project 3 lab, so MISP is published on **7443** and its `BASE_URL` set to
> match. A self-signed TLS certificate was generated into `misp/ssl/` for the HTTPS listener.

Services verified healthy; the API returned `version 2.5.53` and authenticated the admin key
(`role_id 1`).

---

## 3. Threat-intelligence population (`scripts/01_populate_misp.py`)

Two fully-featured MISP events were built with PyMISP and **published**:

### Event 1 — "Zeus / Zbot banking-trojan campaign" (malware infection use case)
- **Threat level** High · **Analysis** Completed · **TLP:amber** · malware-category Banking-Trojan.
- **10 IOCs**: C2 domain `update-microsoft-secure.biz`, C2 IP, C2 gate URL (`/gate.php`), config
  URL (`/cfg/config.bin`), the legacy IE7 user-agent, dropped artefacts (`sdra64.exe`,
  `lowsec\local.ds`, `lowsec\user.ds`), a dropper hash, and the Winlogon `Userinit` persistence
  registry value.
- **MITRE ATT&CK galaxy** attached as real clusters: Ingress Tool Transfer (**T1105**), Registry
  Run Keys / Startup Folder (**T1547.001**), Process Injection (**T1055**), Exfiltration Over C2
  Channel (**T1041**), Application Layer Protocol: Web Protocols (**T1071.001**), Dynamic
  Resolution: DGA (**T1568.002**).
- Critical IOCs (C2 domain, gate URL, dropper hash) carry the `ioc:critical` tag for the alert
  workflow. See `screenshots/02_event_zeus.png`.

### Event 2 — "ACME-themed credential phishing wave" (phishing use case)
- **Threat level** Medium · **Analysis** Ongoing · **TLP:green**.
- **6 IOCs**: phishing domain `acme-login-secure.com`, harvesting URL, spoofed sender, lure
  subject, hosting IP `45.137.21.9`, attachment hash.
- ATT&CK clusters: Phishing (**T1566.002**), Spearphishing Link (**T1566.002**), Credentials
  from Password Stores (**T1555**). See `screenshots/03_event_phishing.png`.

`screenshots/01_events_index.png` shows both events with their ATT&CK clusters and TLP tags.

---

## 4. Automated critical-IOC alerting (`scripts/02_ioc_alerting.py`)

The script queries MISP for every attribute tagged `ioc:critical` **and** `to_ids=true`, and
raises an alert record for each (→ `scripts/alerts/critical_ioc_alerts.json`). In the live run it
raised **4 critical alerts**: the Zeus C2 domain, the Zeus C2 gate URL, the Zeus dropper hash, and
the phishing domain. This models the "block/hunt immediately" tier a SOC wires to email/Slack.

---

## 5. MISP → SIEM integration (`scripts/03_siem_integration.py`)

1. **Export.** Every `to_ids` IOC is exported to `scripts/out/threat_intel.csv` — the file a
   **Splunk lookup, a QRadar reference set, or a Wazuh CDB list** consumes. 15 IOCs exported.
2. **Match.** The script then scans real SIEM log files for those IOCs. Run against **Project 1's
   actual evidence** (`suricata_fast.log`, `c2_panel.log`), it produced **36 matches**
   (→ `scripts/out/ioc_matches.json`) — the Zeus C2 IP `172.28.0.66` and domain
   `update-microsoft-secure.biz` repeatedly, each linked back to MISP event 1.

This closes the loop end-to-end: **intelligence authored in MISP → exported as a feed → matched
in live detection logs.** The same `threat_intel.csv` feeds the **Project 3** Wazuh CDB list
(rule 100450), so the IOC `45.137.21.9` present in both projects demonstrates one shared feed
driving two SIEMs. See `screenshots/06_ioc_siem_loop.png`.

---

## 6. Response playbooks (`playbooks/`)

- **PB-01 — Banking-trojan (Zeus) infection:** detection → analysis → containment → eradication
  → recovery → intel feedback, mapped to T1105 / T1547.001 / T1055 / T1071.001 / T1041 / T1568.002.
- **PB-02 — Credential phishing:** mail claw-back, proxy/DNS blocking, forced credential reset,
  takedown request, mapped to T1566.002 / T1598 / T1555.

The full ATT&CK technique→IOC→mitigation mapping is in `mitre/threat_intelligence_mapping.md`.

---

## 7. Mapping to the evaluation criteria

| Criterion | Evidence |
|---|---|
| TIP deployment | MISP 2.5.53 via Docker; §2 |
| Threat-intel creation (events, IOCs) | 2 events, 16 IOCs, published; §3, `screenshots/01–04` |
| MITRE ATT&CK integration | ATT&CK galaxy clusters on both events; §3, `screenshots/05` |
| Automated alerting | 4 critical-IOC alerts; §4 |
| SIEM integration | IOC export + 36 matches in Project 1 logs; §5, `screenshots/06` |
| Response playbooks | PB-01 (malware) + PB-02 (phishing); §6 |
| Documentation | this report, README, slide deck |

## 8. Notes / substitutions
- **SIEM:** the brief allows Splunk **or** QRadar; we reuse Project 1's Splunk evidence for the
  match test and feed the same export into Project 3's Wazuh CDB list — a vendor-neutral IOC
  lookup demonstrated against two SIEMs.
- A couple of ATT&CK tag strings that did not match a galaxy cluster value in this MISP build
  remained as plain tags; the six core techniques attached as real galaxy clusters (§3).
- All data is lab/training intelligence; hashes marked "(lab placeholder)" are synthetic.
