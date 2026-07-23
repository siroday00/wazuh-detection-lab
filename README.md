# SOC Engineering Lab

A home Security Operations Center built end-to-end on free / open-source tooling — from
detection engineering through to an automated alert-to-case pipeline. This repo documents
how the platform was **deployed, integrated, and tuned**, phase by phase, with custom
detections mapped to MITRE ATT&CK.

> Built and operated by a working SOC analyst moving into detection & platform engineering.

---

## Architecture

```
[Kali attacker]            [Ubuntu — SIEM + IR platform]              [TheHive]
      |                              |                                     |
      |  simulated attacks           |  Wazuh (SIEM) + Suricata (NIDS)     |  analyst
      +--------------------------->  rule engine / MITRE mapping           |  triage
                                     |                                     |  & cases
                                     +-- wazuh-integratord --> TheHive API-+
                                         (auto alert-to-case pipeline)

Endpoint: Windows 11 + Wazuh agent + Sysmon
```

| Host | Role | Key services |
|------|------|--------------|
| Ubuntu Server | SIEM + IR platform | Wazuh (manager/indexer/dashboard), Suricata, TheHive |
| Windows 11 | Monitored endpoint | Wazuh agent + Sysmon |
| Kali Linux | Attacker | Offensive tooling for detection validation |

Hypervisor: VMware Workstation. Entire stack is free / open-source.

---

## Build Log (phases)

| Phase | Focus | Status | Writeup |
|-------|-------|--------|---------|
| 1 | Lab foundation — VMware networking, VM setup | ✅ | — |
| 2 | SIEM fundamentals — Wazuh, agents, rules, decoders, FIM, dashboards | ✅ | — |
| 3 | Attack & detect — custom detections, MITRE mapping | ✅ | [Detection Catalog](detections/DETECTION_CATALOG.md) |
| 4 | Expand stack — Suricata, TheHive, alert-to-case pipeline | ✅ | [Suricata](docs/network-detection-suricata.md) · [Wazuh→TheHive](docs/phase-04-wazuh-thehive.md) |
| 5 | Enrichment & automation — Cortex, SOAR (Shuffle), Active Directory | 🔜 | — |
| 6 | Operations — "day in the life" of a SOC engineer (capstone) | 🔜 | — |

---

## Detection Coverage (MITRE ATT&CK)

Custom detections written and validated against emulated attacks:

| Tactic | Technique | Detection |
|--------|-----------|-----------|
| Credential Access | T1110 — Brute Force | Custom Wazuh rule (SSH failed-login aggregation) |
| Execution | T1059.001 — PowerShell | Custom Wazuh rule (Sysmon-based) |
| Credential Access | T1003.002 — Security Account Manager | Custom Wazuh rule |
| Discovery | T1046 — Network Service Discovery | Custom Wazuh rule + Suricata SYN-scan rule |

Full details, logic, and validation in the [Detection Catalog](detections/DETECTION_CATALOG.md).

---

## Skills Demonstrated

- **Platform deployment** — multi-VM SIEM/IR stack from scratch on constrained resources
- **Detection engineering** — custom Wazuh rules/decoders, Suricata rules, ATT&CK mapping, FP tuning
- **Tool integration** — Wazuh → TheHive automated alert pipeline (custom Python integration, TheHive 5 API)
- **Attack emulation** — validating detections against realistic adversary techniques
- **Documentation** — reproducible build notes and detection catalogs

---

## Repository Layout

```
├── README.md                      this page
├── docs/                          phase writeups & integration guides
├── detections/                    detection catalog (rules + logic + ATT&CK)
├── integrations/                  integration code (secrets redacted)
└── screenshots/                   evidence / validation captures
```

---

## Notes

This is an isolated lab environment. All IP addresses are non-routable lab addresses and
**no credentials, API keys, or secrets are committed** to this repository.
