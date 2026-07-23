# SOC Home Lab — Detection Catalog

A running catalog of custom detection rules engineered and validated in my home SOC lab. Each entry documents the threat, the detection logic, the data source, the MITRE ATT&CK mapping, and how the rule was tested against live attack telemetry.

## Lab Environment

| Component | Details |
|-----------|---------|
| Hypervisor | VMware Workstation (Windows 11 host) |
| SIEM | Wazuh (all-in-one) — Ubuntu Server, `192.168.10.50` |
| Monitored endpoint | Windows 11 + Wazuh agent (id 001) + Sysmon (SwiftOnSecurity config), `192.168.10.34` |
| Attacker | Kali Linux, `192.168.10.35` |
| Rule file | `/var/ossec/etc/rules/local_rules.xml` on the Wazuh manager |

All detections are custom rules layered on top of the Wazuh ruleset, mapped to MITRE ATT&CK, and validated by generating real (or safely simulated) attack activity and confirming the alert fired in the Wazuh dashboard.

---

## Detection Summary

| Rule ID | Technique | ATT&CK ID | Tactic | Data Source | Rule Pattern | Severity |
|---------|-----------|-----------|--------|-------------|--------------|----------|
| 100002 | SSH Brute Force | T1110 | Credential Access | Linux `auth.log` | Frequency correlation | 10 |
| 100003 | Windows Logon Brute Force | T1110 | Credential Access | Windows Security (EID 4625) | Frequency + same-field correlation | 12 |
| 100004 | Suspicious PowerShell | T1059.001 | Execution | Sysmon (EID 1) | Regex / signature match | 13 |
| 100005 | SAM Hive Dump | T1003.002 | Credential Access | Sysmon (EID 1) | Built-in rule enrichment (`if_sid`) | 14 |

Three distinct detection-engineering patterns are represented: **volume-based correlation**, **content/signature matching**, and **enrichment of vendor rules**. This reflects the reality that detections fall into two broad classes — those defined by *how often* something happens, and those defined by *what a single event contains* — plus the common operational task of tuning existing vendor detections.

---

## Rule 100003 — Windows Logon Brute Force (T1110)

**Threat.** An attacker repeatedly attempts to authenticate against a Windows account with different passwords. A single failed logon is normal user behavior; a burst of failures against the same account in a short window indicates a brute-force attempt.

**Data source.** Windows Security log, Event ID 4625 ("An account failed to log on"), forwarded by the Wazuh agent. Individual failures are caught by built-in rule 60122.

**Detection logic.** Fire when 5 or more failed logons target the *same* username within 120 seconds. The `same_field` condition ensures the rule detects a *targeted* attack against one account rather than counting unrelated failures across many accounts, which reduces false positives.

```xml
<rule id="100003" level="12" frequency="5" timeframe="120">
  <if_matched_sid>60122</if_matched_sid>
  <same_field>win.eventdata.targetUserName</same_field>
  <description>Windows brute force: 5+ failed logons for same user in 120s (T1110)</description>
  <mitre>
    <id>T1110</id>
  </mitre>
</rule>
```

**Rule pattern.** Volume-based correlation. `if_matched_sid` counts repeated matches of a lower-level rule over a `timeframe`; `same_field` groups those matches by a shared field value.

**Validation.** Generated 10 rapid failed logons for `socadmin` on the endpoint and confirmed rule 100003 fired at level 12 in the Wazuh dashboard, correlating the individual 4625 events into a single brute-force alert.

**Engineering note.** The stock 4625 rule (60122) maps to T1531 (Account Access Removal), which is a poor fit for a brute-force pattern. This custom rule corrects the mapping to **T1110 (Brute Force)** — an example of custom rules producing more accurate threat intelligence than defaults. Also debugged a field-path issue: within rule syntax the field is referenced as `win.eventdata.targetUserName`, not the dashboard's `data.win.eventdata.targetUserName`.

---

## Rule 100004 — Suspicious PowerShell Execution (T1059.001)

**Threat.** Attackers "live off the land" using PowerShell, frequently obfuscating commands with Base64 encoding, hidden windows, execution-policy bypasses, or download cradles that pull and run remote code in memory. These flags rarely appear in legitimate interactive use.

**Data source.** Sysmon Event ID 1 (process creation), which records the full command line of every launched process.

**Detection logic.** Fire when a process-creation command line contains any of a set of high-signal PowerShell abuse indicators (encoded command, no-profile, hidden window, execution-policy bypass, Base64 decode, download string, invoke-expression).

```xml
<rule id="100004" level="13">
  <if_group>sysmon_eid1_detections</if_group>
  <field name="win.eventdata.commandLine" type="pcre2">(?i)(-enc\s|-encodedcommand|-nop\s|-noprofile|-w\s+hidden|-windowstyle\s+hidden|-exec\s+bypass|-executionpolicy\s+bypass|frombase64string|downloadstring|iex\s|invoke-expression)</field>
  <description>Suspicious PowerShell: obfuscation/download-cradle flags detected (T1059.001)</description>
  <mitre>
    <id>T1059.001</id>
  </mitre>
</rule>
```

**Rule pattern.** Content / signature match. A single occurrence is enough to be suspicious, so the rule inspects the *contents* of one event with a case-insensitive PCRE2 regex rather than counting occurrences over time.

**Validation.** Executed `powershell.exe -EncodedCommand <base64>` (decoding to a harmless `Write-Host` string) on the endpoint and confirmed rule 100004 fired at level 13. The built-in rule 92057 also fired on the same event; the custom rule is intentionally broader, covering obfuscation flags beyond plain Base64 that the stock rule does not catch.

**Engineering note.** This rule adds value precisely where vendor rules fall short — by matching a wide set of obfuscation and download-cradle techniques, not just one.

---

## Rule 100005 — SAM Hive Dump via reg.exe (T1003.002)

**Threat.** Local account password hashes live in the Windows SAM registry hive. An attacker with administrative access can copy this hive to a file with `reg save HKLM\SAM ...`, then exfiltrate it and crack the hashes offline. Legitimate use of `reg save` against SAM/SYSTEM/SECURITY is extremely rare, making this a high-fidelity signal.

**Data source.** Sysmon Event ID 1 (process creation). The built-in rule 92026 already detects this pattern.

**Detection logic.** Fire whenever built-in rule 92026 matches, re-classifying the event as a confirmed credential-dumping alert with custom severity and description.

```xml
<rule id="100005" level="14">
  <if_sid>92026</if_sid>
  <description>Credential dumping confirmed: SAM hive saved via reg.exe (custom, T1003.002)</description>
  <mitre>
    <id>T1003.002</id>
  </mitre>
</rule>
```

**Rule pattern.** Enrichment of a vendor rule. `if_sid` fires on a *single* match of a parent rule (contrast with `if_matched_sid`, which counts multiple matches over a timeframe). This is the standard mechanism for tuning, re-scoring, or adding context to existing detections.

**Validation.** Ran `reg save HKLM\SAM C:\Windows\Temp\sam_dump.hive` on the endpoint (dump file deleted immediately afterward for hygiene) and confirmed rule 100005 fired at level 14, mapped to T1003.002.

**Engineering note.** Initially attempted a standalone regex rule matching `reg.exe` and the hive path, but it never fired — the built-in rule 92026 matched first and terminated evaluation. Switching to `if_sid` chaining resolved this and is the correct approach for building on an existing detection rather than competing with it.

---

## Key Lessons Captured

- **Two detection classes.** Volume-based threats (brute force) call for frequency correlation; single-event threats (malicious command execution) call for content/signature matching. Nearly every detection fits one of these.
- **Field paths differ between the dashboard and rule syntax.** The dashboard shows `data.win.eventdata.*`; rules reference `win.eventdata.*` without the `data.` prefix. This was a repeat source of non-firing rules until corrected.
- **Read the raw event before writing the rule.** Inspecting the event JSON to confirm real field names and values is the single most reliable way to write a rule that fires on the first try.
- **Vendor rules are strong for common techniques; custom rules add the most value where the vendor didn't look** (tuned thresholds, broader obfuscation coverage, corrected MITRE mappings, enrichment).
- **Rule evaluation is not retroactive.** A newly added rule only matches events ingested after it loads, so validation always requires generating fresh activity.
- **`if_sid` vs `if_matched_sid`.** The former fires on a single parent match (enrichment); the latter counts repeated matches over a timeframe (correlation).

---

## Endpoint Telemetry vs. Network Telemetry

An nmap port scan run from the attacker VM produced **no detectable events** on the endpoint, while brute-force and command-execution attacks generated rich telemetry. This demonstrated firsthand the gap between endpoint logging (blind to network-layer reconnaissance) and network sensors. Closing that gap with a network IDS (Suricata) is the next phase of the lab.

---

*Home SOC lab — detection engineering practice. All attacks performed against lab systems I own and control.*
