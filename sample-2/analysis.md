# Sample 2: Malware Analysis Report

**Sample:** `sample2.exe`
**Detection label:** Trojan.Metasploit.A
**Analysis type:** Behavioural and network analysis (PicoSecure sandbox)
**MITRE ATT&CK (candidate):** T1082, T1071.001

> **Handling note:** Network indicators in this report are defanged (`[.]` in place of `.`, `hxxp` in place of `http`) so they cannot be clicked or resolved by accident. Refang them only when searching your own logs.

## Sample information

| Attribute | Details |
|---|---|
| Sample name | `sample2.exe` |
| SHA256 | `d576245e85e6b752b2fdffa43abaab1b2e1383556b0169fd04924d6cebc1cdf9` |
| Detection label | Trojan.Metasploit.A |
| Analysis platform | PicoSecure |
| Analysis type | Behavioural and network analysis |

## Executive summary

The investigation identified `sample2.exe` as a suspicious executable with the detection label `Trojan.Metasploit.A`.

The analysis reported an outbound connection to an external IP address over TCP port 4444, alongside HTTP communication and host reconnaissance activity. These findings are consistent with possible remote-access or command-and-control behaviour. Further investigation is needed to establish the sample's full capabilities and impact.

The detection label is a classification result. It does not on its own prove that a successful remote session was established.

## Network analysis

### External communication

| Indicator | Value |
|---|---|
| Destination IP | `154[.]35[.]10[.]113` |
| Destination port | TCP 4444 |
| Protocol | HTTP |
| HTTP request | `GET /uvLk8YI32` |
| URL | `hxxp://154[.]35[.]10[.]113:4444/uvLk8YI32` |

### DNS activity

| Indicator | Value |
|---|---|
| Domain | `emudyn[.]bresonicz[.]info` |
| Resolved IP | `62[.]123[.]140[.]9` |

The evidence identifies these indicators separately. It does not establish that `62[.]123[.]140[.]9` and `154[.]35[.]10[.]113` served the same role.

### Other connections

The sandbox also recorded connections to `40[.]97[.]128[.]3:443` and `40[.]97[.]128[.]4:443`. The report associated these addresses with Microsoft services, so they should not be classified as malicious on this evidence alone.

## Host reconnaissance

The sample showed activity involving:

- reading the Windows Machine GUID
- checking Local Security Authority (LSA) protection
- reading the computer name
- checking supported system languages

This is consistent with host and environment discovery.

## MITRE ATT&CK mapping

| Tactic | Technique | Relevance |
|---|---|---|
| TA0007 Discovery | T1082 System Information Discovery | Reading host information |
| TA0011 Command and Control | T1071.001 Web Protocols (candidate) | HTTP communication observed |

The TCP port 4444 connection is suspicious, but a port number alone does not establish a specific Metasploit technique or prove successful command and control.

## Indicators of compromise

| Type | Value | Context |
|---|---|---|
| SHA256 | `d576245e85e6b752b2fdffa43abaab1b2e1383556b0169fd04924d6cebc1cdf9` | `sample2.exe` |
| IP address | `154[.]35[.]10[.]113` | Destination of the HTTP request |
| Port | TCP 4444 | Connection port |
| HTTP path | `/uvLk8YI32` | Requested path |
| Domain | `emudyn[.]bresonicz[.]info` | DNS activity |
| IP address | `62[.]123[.]140[.]9` | Resolved address for the domain |

## Recommended defensive actions

1. Search endpoint telemetry for the sample's SHA256 hash.
2. Investigate outbound connections to `154[.]35[.]10[.]113:4444`.
3. Review DNS and proxy logs for `emudyn[.]bresonicz[.]info`.
4. Identify the process responsible for the suspicious network activity.
5. Inspect related process creation and persistence events.
6. Apply containment and blocking where malicious activity is confirmed.

## What the evidence does not show

- A successful remote session or confirmed command and control
- Data exfiltration
- A confirmed relationship between the two external IP addresses
- Malicious intent behind the Microsoft-associated connections

## Conclusion

Sample 2 showed suspicious outbound network communication and host reconnaissance. The `Trojan.Metasploit.A` classification and the connection to TCP port 4444 warrant further investigation. The evidence supports a suspected malicious communication pattern but does not establish successful remote access or data exfiltration.
