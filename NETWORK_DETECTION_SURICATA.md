# SOC Home Lab — Network Detection (Suricata IDS)

This document covers the network-layer detection capability in my home SOC lab, built with Suricata as a Network Intrusion Detection System (NIDS). It complements the endpoint detections documented in `DETECTION_CATALOG.md`, giving the lab two independent detection layers — endpoint (Wazuh + Sysmon) and network (Suricata) — which is the standard architecture of a real Security Operations Center.

## Why a Network Sensor

Endpoint logging is blind to activity that does not generate a host log. During Phase 3, an Nmap port scan run against a monitored endpoint produced **no endpoint alerts at all** — a port scan is just packets arriving at the network stack, and the operating system does not record "I was scanned." This is the fundamental gap that a network sensor fills: Suricata inspects traffic on the wire directly, so it can detect reconnaissance, exploits, and command-and-control traffic that never touch a host log.

The guiding principle demonstrated in this phase: **endpoint detection and network detection cover each other's blind spots, so a mature SOC runs both.**

## Deployment

| Item | Details |
|------|---------|
| Software | Suricata 8.0.6 (installed from the official OISF stable repository) |
| Host | Ubuntu Server (same VM as the Wazuh manager), `192.168.10.50` |
| Monitored interface | `ens33` (the interface carrying lab traffic — confirmed with `ip -br addr` rather than assuming `eth0`) |
| Capture method | AF_PACKET |
| Mode | IDS (detect and alert, not inline blocking) |
| Ruleset | Emerging Threats (ET) Open — 68,016 rules downloaded, 52,080 enabled via `suricata-update` |
| Service | Runs as a systemd service, enabled to auto-start on boot |

## Key Lessons From the Build

**Sensor placement determines visibility.** The first scan was aimed at a different host (the Windows endpoint). Because that traffic did not traverse the interface Suricata monitors, the sensor never saw it and produced no alert. A network sensor can only detect traffic that actually passes through the interface it watches. Scanning the sensor's own host directly confirmed detection worked. In a production environment this is why sensors are placed on SPAN/mirror ports, inline chokepoints, or gateways.

**Signature detection vs. behavioral detection.** The ET Open ruleset contains many Nmap-related rules, but they target *specialized* scan features (OS-detection probes, SIP scans, specific NSE scripts, Heartbleed checks). None of them caught a plain SYN scan (`nmap -sS`), because a SYN scan has no unique payload string to match — it is defined by *behavior* (one source touching many ports very quickly), not by content. Detecting it requires a **threshold/rate-based rule** that counts events over time, not a content signature. This is the same volume-vs-content distinction that applies to SIEM detection.

**Live sensors are noisy.** Within seconds of going live, Suricata logged large volumes of benign informational alerts (Spotify P2P, Windows Update P2P). A major part of network analysis is filtering this informational hum to surface the genuinely suspicious. Alert priority is a key triage aid — the custom scan rule fires at Priority 2, standing out above the Priority 3 background noise.

---

## Custom Rule — Nmap SYN Scan Detection

**Threat.** Port scanning is reconnaissance — an attacker mapping which services are exposed on a target before choosing an attack. A SYN scan is the most common technique. It is invisible to endpoint logging and is not caught by the signature-based Nmap rules in ET Open, so a custom behavioral rule is required.

**Detection logic.** Fire when a single source sends 20 or more bare-SYN TCP packets to the monitored network within 10 seconds — the signature of a rapid port sweep. Normal traffic does not produce this pattern; a scan does.

```
alert tcp any any -> $HOME_NET any (msg:"CUSTOM SCAN Possible Nmap SYN scan detected"; flags:S; threshold:type both, track by_src, count 20, seconds 10; classtype:attempted-recon; sid:1000001; rev:1;)
```

**Rule breakdown:**

| Element | Meaning |
|---------|---------|
| `alert tcp any any -> $HOME_NET any` | Alert on TCP from any source/port to any port on the local network |
| `flags:S` | Match packets with only the SYN flag set — the hallmark of a SYN scan |
| `threshold: ... count 20, seconds 10` | Only fire when the threshold of 20 matching packets in 10 seconds is met (the volume logic) |
| `track by_src` | Count per source IP, so the threshold measures one attacker's behavior |
| `classtype:attempted-recon` | Categorizes the alert as reconnaissance |
| `sid:1000001` | Unique rule ID (custom rules use SIDs ≥ 1,000,000 to avoid clashing with vendor rules) |
| `rev:1` | Rule revision number |

**Rule pattern.** Threshold / behavioral detection. This is the network-IDS equivalent of the frequency-correlation logic used for brute-force detection at the SIEM layer — `count`/`seconds` mirrors a frequency-over-timeframe threshold, and `track by_src` mirrors grouping matches by a shared field. Same detection concept, different tooling and syntax.

**Validation.** Ran `nmap -sS 192.168.10.50` from the attacker VM (Kali, `192.168.10.35`) and confirmed the rule fired in `/var/log/suricata/fast.log`:

```
[1:1000001:1] CUSTOM SCAN Possible Nmap SYN scan detected [**] [Classification: Attempted Information Leak] [Priority: 2] {TCP} 192.168.10.35:38978 -> 192.168.10.50:8099
```

![Suricata detecting the Nmap SYN scan from Kali in fast.log](screenshots/suricata-scan-detected.png)

The alert correctly identified the attacker's source IP and fired at elevated priority, standing out from the benign background traffic. This is the same scan that was invisible to endpoint logging in Phase 3 — now caught by the network layer, closing the loop between the two detection tiers.

---

## Detection Layers Summary

| Layer | Tooling | Data Source | Example Detection |
|-------|---------|-------------|-------------------|
| Endpoint | Wazuh + Sysmon | Windows Security log, Sysmon events | Brute force, malicious PowerShell, credential dumping |
| Network | Suricata | Live traffic on `ens33` | Port-scan reconnaissance |

Running both layers means reconnaissance caught on the wire, and post-compromise host activity caught on the endpoint — neither blind spot left uncovered.

---

*Home SOC lab — network detection engineering practice. All scanning performed against lab systems I own and control.*
