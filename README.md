# Project 2 — Threat Intelligence & Response using MISP and MITRE ATT&CK

**Student:** Omar Osama Moghazi · **Instructor:** Abdelrahman Raslan · **Code:** SOC-WE-EV-2026

A working **Threat Intelligence Platform (TIP)** built on **MISP**, integrated with the
**MITRE ATT&CK** framework and a SIEM, with response playbooks for two use cases
(banking-trojan infection and credential phishing).

---

## What this project delivers

| Deliverable | Where |
|---|---|
| MISP deployment (Docker) | `misp/docker-compose.yml`, `misp/.env` |
| Populated threat intel (2 events, IOCs, ATT&CK tags) | `scripts/01_populate_misp.py` |
| Automated alerts for critical IOCs | `scripts/02_ioc_alerting.py` → `scripts/alerts/` |
| MISP → SIEM integration + log IOC matching | `scripts/03_siem_integration.py` → `scripts/out/` |
| MITRE ATT&CK mapping document | `mitre/threat_intelligence_mapping.md` |
| Response playbooks (malware + phishing) | `playbooks/PB-01…`, `playbooks/PB-02…` |
| Evidence screenshots | `screenshots/` |
| Technical report + slide deck | `docs/` |

## Architecture

```
  ┌────────────┐   feeds/IOCs    ┌──────────────┐   to_ids IOC export   ┌──────────┐
  │  Analyst   │───────────────▶ │     MISP     │ ────────────────────▶ │  SIEM    │
  │ (PyMISP /  │                 │  (TIP + ATT&CK│   threat_intel.csv    │ (Splunk/ │
  │   Web UI)  │ ◀───────────────│   galaxy)    │ ◀──── IOC matches ──── │  Wazuh)  │
  └────────────┘   enrich/alert  └──────────────┘    log analysis       └──────────┘
        │  critical-IOC automated alerts → SOC → Playbooks PB-01 / PB-02
```

## Run it

```powershell
cd misp
docker compose up -d db redis misp-core misp-nginx misp-modules
# wait for MISP to initialise (first boot builds the DB + keys), then:
#   UI:  https://localhost:8443   (admin@soc-lab.local / SocLabAdmin2026!)

# populate + operate (API key is in misp/.env as ADMIN_KEY)
cd ../scripts
python 01_populate_misp.py https://localhost:8443 <ADMIN_KEY>
python 02_ioc_alerting.py  https://localhost:8443 <ADMIN_KEY>
python 03_siem_integration.py https://localhost:8443 <ADMIN_KEY> ../../P1/docs/evidence/suricata_fast.log ../../P1/docs/evidence/c2_panel.log
```

## Use cases

- **PB-01 — Banking-trojan (Zeus) infection:** detection → analysis → containment →
  eradication → recovery → intel feedback, mapped to T1105 / T1547.004 / T1055 / T1071.001 /
  T1041 / T1568.002.
- **PB-02 — Credential phishing:** mail claw-back, proxy/DNS blocking, credential reset,
  takedown, mapped to T1566.002 / T1598 / T1555.

## SIEM integration

`03_siem_integration.py` exports every `to_ids` IOC from MISP to `out/threat_intel.csv`
(the file a Splunk lookup, QRadar reference set, or Wazuh CDB list consumes) and then scans
real SIEM log files for IOC hits, writing `out/ioc_matches.json`. In testing it matched the
Zeus C2 domain/IP/URL and user-agent from Project 1's Suricata and C2 logs — closing the loop
from intelligence to detection.

## Notes / substitutions
- **SIEM:** the brief allows Splunk **or** QRadar; we reuse the Splunk instance from Project 1
  (and the same IOC export feeds the Wazuh SIEM in Project 3), demonstrating vendor-neutral
  integration via a standard IOC lookup.
- MISP is deployed from the official `misp/misp-docker` images.

## Security note
`misp/.env` and `misp/ssl/` contain **lab-only, throwaway** credentials and a self-signed
certificate, included so the stack is reproducible out of the box. Rotate them before any
non-lab use. The large `misp/files/`, `misp/gnupg/`, `misp/logs/` and `misp/configs/`
directories are MISP **runtime data** (generated on first boot) and are git-ignored.
