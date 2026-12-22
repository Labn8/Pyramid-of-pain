# Sample 6: Malware Investigation Report

**Sample:** `sample6.exe`
**Analysis date:** 5 September 2023
**MITRE ATT&CK:** T1059.003, TA0010 (potential, not confirmed), TA0011 (investigate further)

> **Handling note:** Network indicators are defanged (`[.]` in place of `.`, `hxxp` in place of `http`) so they cannot be clicked or resolved by accident. Refang them only when searching your own logs.

## Sample information

| Attribute | Details |
|---|---|
| File name | `sample6.exe` |
| SHA256 | `853a41260626117512efaae7553514b5f96c43ca17440e3f9f2e83ab92463d1a` |
| MD5 | `fc20dd3e92d637cac866c00f26eeb28b` |
| File size | 341.02 KB |
| Operating system | Windows 10 x64 |
| Analysis date | 5 September 2023 |

## Executive summary

The investigation identified suspicious executable downloads, unusual outbound network communication and multiple command-shell processes launched by `sample6.exe`.

It also identified a suspicious text file named `exfiltr8.log`, created by a child `cmd.exe` process. These behaviours indicate potential payload delivery, command execution and preparation for data exfiltration.

## Network analysis

| Indicator | Value |
|---|---|
| Domain | `contr0l2hax[.]info` |
| External IP | `182[.]44[.]41[.]12` |
| DNS resolution | `contr0l2hax[.]info` to `182[.]44[.]41[.]12` |

| Port | Activity |
|---|---|
| 1499 | HTTP GET request |
| 80 | Network connection |
| 443 | HTTPS download request |

Observed HTTP requests:

- `GET hxxp://contr0l2hax[.]info:1499/kwsx92la`
- `GET hxxps://contr0l2hax[.]info/sample6.exe`

## Process analysis

The suspicious executable was launched from `C:\Users\admin\AppData\Local\Temp\sample6.exe`.

| Process | PID | Relationship |
|---|---|---|
| `explorer.exe` | n/a | Parent of `sample6.exe` |
| `sample6.exe` | 8374 | Suspicious executable |
| `cmd.exe` | 3992 | Child of `sample6.exe` |
| `cmd.exe` | 1432 | Child of `sample6.exe` |
| `cmd.exe` | 2312 | Child of `sample6.exe`, created `exfiltr8.log` |

Three `cmd.exe` processes running as children of `sample6.exe` indicate suspicious command-shell execution that needs further investigation.

## File activity

A child process created this file:

| Attribute | Value |
|---|---|
| Filename | `exfiltr8.log` |
| Created by | `cmd.exe` (PID 2312) |
| Location | `%temp%\exfiltr8.log` |
| File type | Text |

The filename suggests possible data staging or exfiltration. Actual data exfiltration was not established by the available evidence.

## Host reconnaissance

The sample:

- read the Windows Machine GUID
- checked LSA protection
- read the computer name
- checked supported system languages

These activities may help malware profile the compromised host.

## MITRE ATT&CK mapping

| Tactic | Technique | Status |
|---|---|---|
| Execution | T1059.003 Windows Command Shell | Observed |
| Exfiltration | TA0010 Exfiltration | Potential objective, not confirmed |
| Command and Control | TA0011 Command and Control | Investigate further |

## Indicators of compromise

| Type | Value | Context |
|---|---|---|
| SHA256 | `853a41260626117512efaae7553514b5f96c43ca17440e3f9f2e83ab92463d1a` | `sample6.exe` |
| MD5 | `fc20dd3e92d637cac866c00f26eeb28b` | `sample6.exe` |
| Domain | `contr0l2hax[.]info` | Download and HTTP requests |
| IP address | `182[.]44[.]41[.]12` | Resolved address for the domain |
| File | `%temp%\exfiltr8.log` | Created by `cmd.exe` |

## Recommended defensive actions

1. Investigate and contain the suspicious executable.
2. Review process creation logs for `cmd.exe` activity.
3. Examine `exfiltr8.log` for sensitive information.
4. Investigate outbound connections to the identified domain and IP.
5. Review endpoint telemetry for additional suspicious child processes.
6. Preserve relevant evidence for incident response.

## What the evidence does not show

- That any data was successfully exfiltrated
- Whether `exfiltr8.log` contained sensitive information
- Confirmed command-and-control activity

## Conclusion

`sample6.exe` showed suspicious network activity, executable download behaviour and command-shell execution. The creation of `exfiltr8.log` raises concerns about possible data staging, and more evidence is needed to confirm whether information was exfiltrated. The investigation shows the importance of correlating network, process and file activity during malware analysis.
