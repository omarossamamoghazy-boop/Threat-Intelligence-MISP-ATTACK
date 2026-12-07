#!/usr/bin/env python3
"""
01_populate_misp.py  -  Populate MISP with lab threat intelligence (Project 2).

Creates two fully-featured MISP events with IOCs, tags them with the MITRE ATT&CK
galaxy (TTPs), sets threat level / analysis, and publishes them:

  Event 1 : "Zeus / Zbot banking-trojan campaign"   (malware infection use case)
  Event 2 : "ACME-themed credential phishing wave"  (phishing use case)

It also tags critical IOCs so the automated-alert workflow (02_ioc_alerting.py) can
pick them up.  Run with the MISP URL + API key:

    python 01_populate_misp.py https://localhost:8443 <API_KEY>
"""
import sys, urllib3, datetime
urllib3.disable_warnings()
from pymisp import PyMISP, MISPEvent, MISPObject, MISPAttribute

URL = sys.argv[1] if len(sys.argv) > 1 else "https://localhost:8443"
KEY = sys.argv[2]
misp = PyMISP(URL, KEY, ssl=False)


def attack(galaxy_cluster_tag):
    return galaxy_cluster_tag  # e.g. 'misp-galaxy:mitre-attack-pattern="Phishing - T1566"'


def build_zeus():
    e = MISPEvent()
    e.info = "Zeus / Zbot banking-trojan campaign (lab)"
    e.distribution = 0      # your org only
    e.threat_level_id = 1   # high
    e.analysis = 2          # completed
    e.add_tag('tlp:amber')
    e.add_tag('malware_classification:malware-category="Banking-Trojan"')
    # --- MITRE ATT&CK TTPs (galaxy clusters) ---
    for t in ['misp-galaxy:mitre-attack-pattern="Ingress Tool Transfer - T1105"',
              'misp-galaxy:mitre-attack-pattern="Registry Run Keys / Startup Folder - T1547.001"',
              'misp-galaxy:mitre-attack-pattern="Process Injection - T1055"',
              'misp-galaxy:mitre-attack-pattern="Application Layer Protocol: Web Protocols - T1071.001"',
              'misp-galaxy:mitre-attack-pattern="Exfiltration Over C2 Channel - T1041"',
              'misp-galaxy:mitre-attack-pattern="Dynamic Resolution: Domain Generation Algorithms - T1568.002"']:
        e.add_tag(t)
    # --- network IOCs ---
    a = e.add_attribute('domain', 'update-microsoft-secure.biz', category='Network activity', to_ids=True, comment='Zeus C2 domain')
    a.add_tag('ioc:critical'); a.add_tag('kill-chain:Command and Control')
    e.add_attribute('ip-dst', '172.28.0.66', category='Network activity', to_ids=True, comment='Zeus C2 IP (lab)')
    u = e.add_attribute('url', 'http://update-microsoft-secure.biz/gate.php', category='Network activity', to_ids=True, comment='Zeus C2 gate (bot check-in)')
    u.add_tag('ioc:critical')
    e.add_attribute('url', 'http://update-microsoft-secure.biz/cfg/config.bin', category='Network activity', to_ids=True, comment='Zeus encrypted config URL')
    e.add_attribute('user-agent', 'Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 5.1; .NET CLR 2.0.50727)', category='Network activity', comment='Legacy IE7 UA used by Zeus check-ins')
    # --- host IOCs ---
    for fn in ['sdra64.exe', 'lowsec\\local.ds', 'lowsec\\user.ds']:
        e.add_attribute('filename', fn, category='Artifacts dropped', to_ids=True, comment='Zeus dropped artefact')
    h = e.add_attribute('sha256', 'a' * 64, category='Payload delivery', to_ids=True, comment='Zeus dropper hash (lab placeholder)')
    h.add_tag('ioc:critical')
    e.add_attribute('regkey|value',
                    'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\Userinit|userinit.exe,sdra64.exe',
                    category='Persistence mechanism', comment='Winlogon Userinit hijack (T1547.004)')
    return e


def build_phishing():
    e = MISPEvent()
    e.info = "ACME-themed credential phishing wave (lab)"
    e.distribution = 0
    e.threat_level_id = 2   # medium
    e.analysis = 1          # ongoing
    e.add_tag('tlp:green')
    e.add_tag('type:phishing')
    for t in ['misp-galaxy:mitre-attack-pattern="Phishing - T1566.002"',
              'misp-galaxy:mitre-attack-pattern="Spearphishing Link - T1566.002"',
              'misp-galaxy:mitre-attack-pattern="Credentials from Password Stores - T1555"']:
        e.add_tag(t)
    s = e.add_attribute('domain', 'acme-login-secure.com', category='Payload delivery', to_ids=True, comment='Phishing domain mimicking ACME SSO')
    s.add_tag('ioc:critical')
    e.add_attribute('url', 'https://acme-login-secure.com/sso/verify?id=', category='Payload delivery', to_ids=True, comment='Credential-harvesting URL')
    e.add_attribute('email-src', 'it-support@acme-login-secure.com', category='Payload delivery', to_ids=True, comment='Spoofed sender')
    e.add_attribute('email-subject', 'Action required: verify your ACME account within 24h', category='Payload delivery', comment='Lure subject')
    e.add_attribute('ip-dst', '45.137.21.9', category='Network activity', to_ids=True, comment='Phishing kit hosting IP')
    e.add_attribute('sha256', 'b' * 64, category='Payload delivery', to_ids=True, comment='Phishing attachment hash (lab placeholder)')
    return e


def main():
    me = misp.misp_instance_version
    print("Connected to MISP", me.get('version'))
    created = []
    for builder in (build_zeus, build_phishing):
        ev = builder()
        r = misp.add_event(ev, pythonify=True)
        misp.publish(r)
        print(f"[+] created + published event {r.id}: {r.info}  ({len(r.attributes)} attributes)")
        created.append(r.id)
    print("event ids:", created)


if __name__ == "__main__":
    main()
