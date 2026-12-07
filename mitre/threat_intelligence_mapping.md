# Threat-Intelligence → MITRE ATT&CK Mapping (Project 2)

This document maps the two threat-intelligence use cases held in MISP to the MITRE
ATT&CK framework (Tactics → Techniques → Procedures), and records how each technique
is **detected** (SIEM/IDS) and **responded to** (playbook step). MISP stores these
TTPs as `misp-galaxy:mitre-attack-pattern` tags on the events and attributes.

Framework: MITRE ATT&CK Enterprise v15.

---

## Use case 1 — Zeus / Zbot banking trojan  (MISP event: "Zeus / Zbot banking-trojan campaign", TLP:AMBER)

| Tactic | Technique (ID) | Procedure in this campaign | Detection | Response |
|---|---|---|---|---|
| Initial Access / Delivery | Ingress Tool Transfer (T1105) | Dropper fetches `config.bin` from C2 | Suricata sid 9000002; SIEM FIM new-file | PB-01 §2–3 |
| Execution | Masquerading: Match Legitimate Name (T1036.005) | Payload named `sdra64.exe`, injected `svchost.exe` | Wazuh 100xx / Splunk COR-06 | PB-01 §2 |
| Persistence | Boot or Logon Autostart: Winlogon Helper (T1547.004) | `Userinit` value appended with `sdra64.exe` | Sysmon EID 13 / Splunk COR-04 | PB-01 §4 |
| Privilege Esc / Defense Evasion | Process Injection (T1055) | Config injected into `svchost.exe` RWX region | Volatility `malfind`; memory YARA | PB-01 §2 |
| Credential Access | Input Capture: Web Portal Capture (T1056.003) | Form-grab of banking credentials | Host EDR; MISP form-grab IOC | PB-01 §3 (identity) |
| Command & Control | Application Layer Protocol: Web (T1071.001) | `POST /gate.php`, legacy IE7 UA | Suricata sid 9000003/9000004; Splunk COR-01/03 | PB-01 §3 (network) |
| Command & Control | Encrypted Channel: Symmetric (T1573.001) | RC4-encrypted config + reports | Suricata sid 9000006 | PB-01 §3 |
| Command & Control | Dynamic Resolution: DGA (T1568.002) | Random-domain fallback look-ups | Suricata sid 9000007/9000008; Splunk COR-05 | PB-01 §3 (DNS sinkhole) |
| Exfiltration | Exfiltration Over C2 Channel (T1041) | Stolen data in `gate.php` POST body | Suricata sid 9000005 | PB-01 §3 |

## Use case 2 — Credential phishing wave  (MISP event: "ACME-themed credential phishing wave", TLP:GREEN)

| Tactic | Technique (ID) | Procedure | Detection | Response |
|---|---|---|---|---|
| Reconnaissance | Phishing for Information (T1598.003) | Lure email requesting SSO "verification" | Mail gateway; user report | PB-02 §1 |
| Initial Access | Phishing: Spearphishing Link (T1566.002) | Link to `acme-login-secure.com/sso/verify` | Proxy/DNS IOC match (MISP) | PB-02 §2–3 |
| Credential Access | Credentials from Password Stores (T1555) | Harvested SSO credentials | SIEM: POST to kit domain | PB-02 §3 (reset) |
| Collection / Exfiltration | Automated Collection (T1119) | Kit stores submitted creds server-side | SIEM submission events | PB-02 §4 |

---

## How the mapping is operationalised
1. **MISP → ATT&CK:** every event is tagged with its `mitre-attack-pattern` galaxy clusters; the ATT&CK matrix view in MISP shows campaign coverage.
2. **Classification:** incoming IOCs/events are classified by the tactic they serve (kill-chain tag) and by threat level (high/medium/low), driving alert priority.
3. **SIEM hunting:** `to_ids` IOCs are exported to the SIEM lookup (`out/threat_intel.csv`); correlation searches flag any log line matching an IOC and annotate it with the MISP event + ATT&CK technique.
4. **Response:** each technique links to a concrete playbook step (PB-01 / PB-02), so an analyst moves from *detection* → *ATT&CK context* → *action* without guesswork.
