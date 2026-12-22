# Malware Analysis & Detection Engineering Lab

Practical malware analysis and detection engineering investigations, run in a controlled lab environment. Each investigation turns what a sample does into indicators, ATT&CK mappings and a detection idea.

## Project overview

This repository documents investigations into suspicious files: identifying malicious behaviour, extracting Indicators of Compromise (IOCs), mapping activity to the MITRE ATT&CK framework, and developing detection and response strategies.

The aim is to show how malware analysis and threat intelligence translate into practical defensive detection.

## Investigation portfolio

| Sample | Investigation focus | Key skills | Write-ups |
|---|---|---|---|
| 1 | Phishing and the Pyramid of Pain | Hash analysis, IOC blocking, layered detection, TTP identification | [Analysis](sample-1/analysis.md) · [Detection and response](sample-1/detection-response.md) |
| 2 | Metasploit-related network activity | Network analysis, IOC identification, connection monitoring | [Analysis](sample-2/analysis.md) · [Detection](sample-2/detection-rule.md) |
| 3 | Payload delivery | Malware behaviour analysis, network indicators, payload detection | [Analysis](sample-3/analysis.md) · [Detection](sample-3/detection-rule.md) |
| 4 | Windows Defender evasion | Registry monitoring, defence evasion detection | [Analysis](sample-4/analysis.md) · [Detection](sample-4/detection-rule.md) |
| 5 | Network beaconing | Traffic analysis, periodicity analysis, beaconing detection | [Analysis](sample-5/analysis.md) · [Detection](sample-5/detection-rule.md) |
| 6 | Command execution and possible data staging | Process monitoring, command-line detection, behavioural analysis | [Analysis](sample-6/analysis.md) · [Detection](sample-6/detection-rule.md) |

Lessons from across the investigations are in [lessons-learned.md](lessons-learned.md).

## MITRE ATT&CK coverage

| Sample | Techniques and tactics |
|---|---|
| 1 | T1566 Phishing, T1566.001 Spearphishing Attachment, T1204.002 Malicious File (candidates) |
| 2 | T1082 System Information Discovery, T1071.001 Web Protocols (candidate) |
| 3 | T1082, T1016 (candidate), T1071.001 (candidate), T1105 Ingress Tool Transfer |
| 4 | T1562.001 Impair Defenses: Disable or Modify Tools, T1071.001 (candidate) |
| 5 | TA0011 Command and Control, T1071.001, T1105 (candidates) |
| 6 | T1059.003 Windows Command Shell, TA0010 Exfiltration (potential, not confirmed) |

## Cross-sample observations

- **Samples 2 and 3** use the same domain and resolved IP address, and both carry the `Trojan.Metasploit.A` label. This points to shared infrastructure but is not a confirmed link.
- **Samples 3 and 4** both download a file named `backdoor.exe` with a request on TCP 1337 followed by one on TCP 80. The domains and IPs differ, so this suggests a similar delivery method, not the same actor.

## Tools and technologies

- **PicoSecure**: malware analysis and detection engineering exercises
- **Sysmon telemetry**: process, registry and network events used for detection logic
- **Sigma-style rules**: illustrative detection rules, not deployed to a production SIEM
- **MITRE ATT&CK**: adversary behaviour classification
- **Git and GitHub**: version control and documentation

## Skills demonstrated

- Static and behavioural malware analysis
- File hash verification and IOC extraction
- Network traffic, DNS and HTTP investigation
- Process and registry activity analysis
- Detection rule development
- MITRE ATT&CK mapping
- Threat intelligence and IOC-based detection
- Incident investigation and response
- Pyramid of Pain application

## Investigation methodology

Each investigation follows the same workflow:

1. Examine the sample and the available supporting evidence.
2. Identify suspicious file, process, registry and network activity.
3. Extract and document relevant IOCs.
4. Analyse the behaviour and identify applicable ATT&CK techniques.
5. Develop detection logic and response recommendations.
6. Document findings, limitations and lessons learned.

## Detection approaches explored

- Hash-based detection and blocking
- Network indicator detection
- Domain and IP-based monitoring
- Suspicious process and command-line activity
- Registry modification monitoring
- Periodic connection and beaconing analysis
- Behaviour-based detection using adversary TTPs

## Handling note

Network indicators in these write-ups are defanged (`[.]` in place of `.`, `hxxp` in place of `http`) so they cannot be clicked or resolved by accident. Refang them only when searching your own logs. No malware samples are stored in this repository.

## Disclaimer

All investigations are for educational and defensive cybersecurity purposes.

Findings are based on the available investigation evidence. Suspicious activity is not automatically treated as proof of successful compromise, command and control, payload execution or data exfiltration.

## Repository structure

```
malware-analysis-detection-engineering/
├── README.md
├── lessons-learned.md
├── sample-1/   Phishing and Pyramid of Pain
├── sample-2/   Metasploit-related network activity
├── sample-3/   Payload delivery
├── sample-4/   Windows Defender evasion
├── sample-5/   Network beaconing
└── sample-6/   Command execution and possible data staging
```

## Project status

Six malware investigations have been documented. The repository will grow as more investigations, detection rules and defensive analysis exercises are completed.
