# Playbook PB-02 — Credential Phishing

**Use case:** A credential-harvesting phishing campaign targeting staff (spoofed SSO / "verify your account" lure).
**Trigger sources:** User report · mail-gateway alert · MISP `ioc:critical` phishing-domain match in proxy/DNS logs.
**MITRE ATT&CK:** T1566.002 (Spearphishing Link), T1598 (Phishing for Information), T1555 (Credentials from Password Stores)
**Severity:** Medium → High · **SLA:** acknowledge 15 min, contain 30 min.

---

## 1. Detection & Triage
| Step | Action | Tool |
|---|---|---|
| 1.1 | Receive report/alert; capture the email headers, sender, subject and link | Mail gateway / user report |
| 1.2 | Match the sender domain / URL / IP against MISP (`search attributes`) | MISP |
| 1.3 | If it matches a published phishing event → confirmed; else create a new MISP event | MISP |
| 1.4 | Identify all recipients of the campaign (same subject / sender / URL) | Mail gateway search |

## 2. Analysis
- Detonate the link in a sandbox (never on a production host) to confirm it is a credential-harvesting page and capture the kit's hosting IP.
- In the SIEM, search proxy/DNS logs for the phishing **domain/URL**: anyone who *clicked* is a potential victim; anyone who *submitted* (POST to the kit) is a confirmed victim.
- Enrich the MISP event with the hosting IP, any redirector domains, and the kit hash.

## 3. Containment
1. **Mail:** quarantine/purge the phishing email from all mailboxes (claw-back).
2. **Web/DNS:** block the phishing domain + URL + hosting IP at the proxy and DNS (push from MISP `threat_intel.csv`).
3. **Identity:** force password reset + re-MFA for every user who submitted credentials; revoke sessions and tokens.

## 4. Eradication
- Report the phishing site to the hosting provider / registrar for takedown.
- Remove any mail-forwarding rules or OAuth grants the attacker created on compromised mailboxes (common follow-on).

## 5. Recovery
- Restore normal mail flow; confirm no further submissions to the kit in the SIEM.
- Add the campaign's IOCs to the blocklist watchlist for 30 days.

## 6. Lessons Learned & Intel Feedback
- Publish the MISP event (TLP:GREEN where appropriate) with all IOCs and the ATT&CK mapping.
- Run targeted awareness training for clickers; measure repeat-click rate.
- Tune the mail gateway rule that missed the campaign.

**Response time targets:** Detect → Triage ≤ 15 min · Contain ≤ 30 min · Eradicate ≤ 4 h · Recover ≤ 24 h.
