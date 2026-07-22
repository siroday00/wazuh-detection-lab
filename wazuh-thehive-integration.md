# Phase 4 — Wazuh → TheHive Integration (Alert-to-Case Pipeline)

**Home SOC Lab | Detection Engineering & Incident Response**

This phase connects the detection layer (Wazuh SIEM) to the case-management layer
(TheHive) so that qualifying Wazuh detections are **automatically** forwarded to
TheHive as alerts. This is the core "alert-to-case" pipeline that a real Security
Operations Center runs on: a detection fires, an alert lands in the analyst's queue,
and the analyst triages it and promotes it to a case — with no manual copying.

---

## Objective

Build and validate an automated pipeline where a simulated attack is detected by
Wazuh and results in an alert being created in TheHive, enriched with severity,
MITRE ATT&CK context, and observables (IOCs) — end to end, with no human in the loop
until triage.

---

## Lab Environment

| VM | IP | Role | Key services |
|----|----|------|--------------|
| Ubuntu Server | `192.168.10.50` | SIEM + IR platform | Wazuh manager/indexer/dashboard, Suricata, TheHive 5.7.3 |
| Windows 11 | `192.168.10.34` | Monitored endpoint | Wazuh agent (001) + Sysmon |
| Kali Linux | `192.168.10.35` | Attacker | Hydra, offensive tooling |

Hypervisor: VMware Workstation. All tooling free / open-source.

---

## Architecture — Data Flow

```
[Kali attacker]                [Ubuntu: SIEM + IR]                    [TheHive UI]
      |                                |                                   |
      |  SSH brute force               |                                   |
      +-----------------------------> Wazuh manager                        |
                                        | (rule engine: T1110 detection)   |
                                        |                                   |
                                        v                                   |
                              wazuh-integratord                             |
                                        | (filters by rule level >= 7)     |
                                        v                                   |
                          custom-w2thive (wrapper) --> custom-w2thive.py    |
                                        | (maps Wazuh alert -> TheHive API) |
                                        |  thehive4py v2 / REST /api/v1     |
                                        +---------------------------------> Alert created
                                                                            (analyst triages,
                                                                             promotes to case)
```

**How it maps to a real SOC:** Wazuh is the detection/telemetry layer (equivalent to
Splunk, Sentinel, Elastic). TheHive is the case-management / SIRP layer. The
integration script is the "glue" that a SOAR platform would otherwise provide. The
Alerts view in TheHive is the analyst's triage inbox; promoting an alert to a case is
the Tier-1 analyst's core daily action.

---

## MITRE ATT&CK Coverage

| Tactic | Technique | Wazuh detection |
|--------|-----------|-----------------|
| Credential Access | **T1110 — Brute Force** | Custom rule `100002` (SSH: 3+ failed logins in 60s) + built-in rules `2502`, `5551` |

Technique IDs and tactics are extracted from the Wazuh alert and attached to the
TheHive alert as tags automatically by the integration script.

---

## Implementation

### 1. Register the integration in Wazuh

Added an `<integration>` block inside `<ossec_config>` in
`/var/ossec/etc/ossec.conf`. The `<level>` value acts as the first noise filter —
`wazuh-integratord` only invokes the script for alerts at or above this rule level.

```xml
<integration>
  <name>custom-w2thive</name>
  <hook_url>http://192.168.10.50:9000</hook_url>
  <api_key>REDACTED</api_key>          <!-- never commit real keys -->
  <alert_format>json</alert_format>
  <level>7</level>
</integration>
```

### 2. Create an API credential in TheHive

Generated an API key for a user in the `SOC-Lab` organization with the
`manageAlert/create` permission. (In production this would be a dedicated **service
account** separate from any human analyst login, for cleaner auditing and easy
revocation — noted here as an intentional lab simplification.)

### 3. Deploy the integration scripts

Two files placed in `/var/ossec/integrations/`:

- `custom-w2thive` — a small shell wrapper Wazuh executes.
- `custom-w2thive.py` — the Python script that maps a Wazuh alert into a TheHive
  alert and creates it via the REST API using **thehive4py v2** (TheHive 5's API is
  incompatible with the older thehive4py v1 used in most online tutorials).

The script maps Wazuh rule level → TheHive severity, extracts source/destination IPs,
hostname, and username into observables, and tags the alert with the agent name and
any MITRE technique/tactic IDs.

### 4. Install the API client into Wazuh's bundled Python

Wazuh ships its own Python interpreter; the library must be installed there, not in
system Python:

```bash
sudo /var/ossec/framework/python/bin/python3 -m pip install 'thehive4py==2.1.0'
```

### 5. Set ownership and permissions

Wazuh refuses to run integration files unless they are owned correctly:

```bash
sudo chmod 750 /var/ossec/integrations/custom-w2thive /var/ossec/integrations/custom-w2thive.py
sudo chown root:wazuh /var/ossec/integrations/custom-w2thive /var/ossec/integrations/custom-w2thive.py
sudo systemctl restart wazuh-manager
```

Confirmed the integration loaded via the manager log:

```
wazuh-integratord: INFO: Enabling integration for: 'custom-w2thive'.
```

---

## Validation

### Attack simulation (Kali → Ubuntu)

An SSH brute force was launched against a **valid** account so the aggregation rule
(repeated failures for the same user) would fire and cross the level-7 threshold:

```bash
hydra -l socadmin -P small.txt ssh://192.168.10.50 -t 4 -V
```

> **Detection-engineering note:** the goal is to generate the *signal* (failed
> authentications), not to actually gain access. Emulate the technique, then confirm
> the detection lights up — the same approach a purple team uses.

### Pipeline confirmation (Ubuntu integration log)

`/var/ossec/logs/integrations.log` showed the script creating alerts in real time:

```
w2thive INFO Created TheHive alert ~XXXXX from Wazuh rule 100002
w2thive INFO Created TheHive alert ~XXXXX from Wazuh rule 2502
```

### Result (TheHive Alerts view)

The attack produced auto-generated alerts in TheHive's Alerts inbox, each with:
- Source = `wazuh`, Type = `wazuh_alert` (proves origin = the integration)
- Severity **High**
- Tags: `T1110`, `Credential Access`, `agent:Wazuh-manager`
- 2 observables per alert (including the attacker IP `192.168.10.35`)

An alert was then **promoted to a case**, completing the full triage workflow.

---

## Screenshots

> Save the images referenced below into a `screenshots/` folder in this repo so the
> links resolve on GitHub.

**1. Attack launched from Kali (Hydra brute force)**

![Hydra brute force from Kali](screenshots/01-hydra-attack.png)

**2. Integration log — alerts being created in real time**

![Wazuh integration log creating TheHive alerts](screenshots/02-integrations-log.png)

**3. TheHive Alerts inbox — auto-generated `[Wazuh]` alerts**

![TheHive alerts view](screenshots/03-thehive-alerts.png)

**4. Alert detail — MITRE tags + observables**

![TheHive alert detail with T1110 and observables](screenshots/04-alert-detail.png)

**5. Promoted to a case — Tier-1 triage complete**

![TheHive case promoted from alert](screenshots/05-promoted-case.png)

---

## Challenges & Lessons Learned

Documenting the debugging is deliberate — resolving these is the actual skill.

- **TheHive 5 vs the tutorials.** Nearly all published Wazuh→TheHive guides use
  `thehive4py` **v1** (`from thehive4py.api import ...`), which is incompatible with
  TheHive 5. Solution: rewrote the script against the **v2** API
  (`from thehive4py import TheHiveApi`, dict-based alerts, `hive.alert.create()`).
- **`Remote integrations not configured`** → the `<integration>` block wasn't yet in
  `ossec.conf`. Resolved by adding it as a direct child of `<ossec_config>`.
- **`File not found inside 'integrations'`** → the config was correct but the script
  files weren't on disk yet. Resolved by deploying both files and setting
  `root:wazuh` ownership with `750` permissions.
- **`ModuleNotFoundError: No module named 'thehive4py'`** → the library was missing
  from Wazuh's **bundled** Python. Resolved with `python3 -m pip install` against
  `/var/ossec/framework/python/bin/`.
- **Attack didn't trip the rule** → the first test used a non-existent username, which
  only produced level-5 "invalid user" events (below the level-7 threshold). Targeting
  a **valid** account triggered the level-10 aggregation rule that qualifies for
  forwarding.

---

## Next Steps (Phase 5 — Job Readiness)

- **Alert tuning:** the initial run forwarded low-value noise (e.g. rootcheck rule
  `510`) alongside the brute-force detections. Refine the forwarding threshold and add
  rule exclusions to reduce analyst alert fatigue — a measurable before/after result.
- **Incident report:** write a formal IR report from the promoted brute-force case
  (T1110), following a standard SOC report structure.
- **Portfolio:** finalize repo structure and documentation for review.

---

## Repo Layout (suggested)

```
wazuh-detection-lab/
├── README.md
├── detection-catalog.md
├── phase-04-wazuh-thehive-integration.md   <- this file
├── integrations/
│   ├── custom-w2thive          (wrapper)
│   └── custom-w2thive.py        (integration script — NO API keys)
└── screenshots/
    ├── 01-hydra-attack.png
    ├── 02-integrations-log.png
    ├── 03-thehive-alerts.png
    ├── 04-alert-detail.png
    └── 05-promoted-case.png
```

> **Security reminder:** never commit the TheHive API key. Keep it out of
> `ossec.conf` snippets (use `REDACTED`) and out of the script.
