# Sample 3: Malware Analysis Report

**Sample:** `sample3.exe`
**Detection label:** Trojan.Metasploit.A
**Analysis type:** Behavioural and network analysis (PicoSecure sandbox)
**MITRE ATT&CK (candidate):** T1082, T1016, T1071.001, T1105

> **Handling note:** Network indicators are defanged (`[.]` in place of `.`, `hxxp` in place of `http`) so they cannot be clicked or resolved by accident. Refang them only when searching your own logs.

## Sample information

| Attribute | Details |
|---|---|
| Sample name | `sample3.exe` |
| SHA256 | `acb9b1260bcd08a465f9f300ac463b9b1215c097ebe44610359bb80881fe6a05` |
| Analysis platform | PicoSecure |
| Analysis type | Behavioural and network analysis |

## Executive summary

The investigation identified suspicious activity from `sample3.exe`, including the download of an additional executable payload named `backdoor.exe`.

The analysis report identified the sample as `Trojan.Metasploit.A`. Network activity involved the domain `emudyn[.]bresonicz[.]info` and the IP address `62[.]123[.]140[.]9`. These findings are consistent with malicious payload delivery and possible remote access activity.

## Key findings

### Malware identification

| Item | Detail |
|---|---|
| Sample | `sample3.exe` |
| Detection label | `Trojan.Metasploit.A` |
| Source | Metasploit-related detection reported by the sandbox |

The label is an analysis result. It should not be treated as independent proof of every capability associated with Metasploit.

### Payload download

The sample downloaded an executable named `backdoor.exe`. Observed HTTP requests:

- `hxxp://emudyn[.]bresonicz[.]info:1337/kzn293la`
- `hxxp://emudyn[.]bresonicz[.]info/backdoor.exe`

This indicates an attempt to retrieve an additional executable payload.

### Network indicators

| Indicator | Value |
|---|---|
| Domain | `emudyn[.]bresonicz[.]info` |
| IP address | `62[.]123[.]140[.]9` |
| Port | TCP 1337 |
| Additional port | TCP 80 |
| Downloaded file | `backdoor.exe` |

DNS resolution associated `emudyn[.]bresonicz[.]info` with `62[.]123[.]140[.]9`.

The report also recorded communication with `40[.]97[.]128[.]4:443`, associated with Microsoft services. This connection should not be classified as malicious on this evidence alone.

### Overlap with Sample 2

The same domain and resolved IP address appear in the [Sample 2 report](../sample-2/analysis.md). Both samples carry the same detection label, which suggests shared infrastructure. Treat that as a lead to investigate, not a confirmed link.

## Host reconnaissance

The sample showed behaviour involving:

- reading the Windows Machine GUID
- checking Local Security Authority (LSA) protection
- reading the computer name
- checking supported system languages

These activities are consistent with host and environment discovery.

## MITRE ATT&CK mapping

| Tactic | Technique | Relevance |
|---|---|---|
| TA0007 Discovery | T1082 System Information Discovery | Reading host information |
| TA0007 Discovery | T1016 System Network Configuration Discovery (candidate) | Needs supporting network-configuration evidence |
| TA0011 Command and Control | T1071.001 Web Protocols (candidate) | HTTP communication observed |
| TA0011 Command and Control | T1105 Ingress Tool Transfer | Download of an additional executable payload |

These are candidate mappings based on observed behaviour.

## Indicators of compromise

| Type | Value | Context |
|---|---|---|
| SHA256 | `acb9b1260bcd08a465f9f300ac463b9b1215c097ebe44610359bb80881fe6a05` | `sample3.exe` |
| Domain | `emudyn[.]bresonicz[.]info` | Payload host |
| IP address | `62[.]123[.]140[.]9` | Resolved address for the domain |
| Filename | `backdoor.exe` | Downloaded payload |
| Port | TCP 80 | HTTP download |
| Port | TCP 1337 | Additional communication |

## Recommended defensive actions

1. Investigate endpoints that contacted the identified domain and IP.
2. Search endpoint telemetry for `backdoor.exe`.
3. Review process creation events around the download activity.
4. Inspect DNS and proxy logs for related communication.
5. Validate the downloaded file's hash and reputation.
6. Apply containment measures if malicious activity is confirmed.

## What the evidence does not show

- That the downloaded payload executed successfully
- That a persistent remote-control channel was established
- Persistence, or successful remote access
- Malicious intent behind the Microsoft-associated connection

## Conclusion

Sample 3 showed suspicious network communication, host reconnaissance and the retrieval of an additional executable payload. The findings support investigating payload delivery and possible command and control. Further endpoint evidence is needed to confirm execution, persistence or successful remote access.
