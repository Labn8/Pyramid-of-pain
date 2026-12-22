# Sample 2: Suspicious Network Connection Detection

**Scenario:** Possible Metasploit-related malware calling out over TCP 4444
**Data source:** Sysmon Event ID 3 (Network Connection)
**MITRE ATT&CK (candidate):** TA0011 Command and Control, T1071.001 Web Protocols
**Related:** [Malware analysis report](analysis.md)

> **Handling note:** Network indicators in the text are defanged. The detection rule in section 4 needs the real address to work, so it is the only place the IP appears in full.

## Detection objective

Identify suspicious outbound connections associated with possible Metasploit-related malware activity.

In the investigation, `sample2.exe` communicated with:

- destination IP `154[.]35[.]10[.]113`
- destination port TCP 4444
- HTTP request `GET /uvLk8YI32`

The sample was also associated with suspicious host reconnaissance behaviour.

## Observed network behaviour

| Field | Observed value |
|---|---|
| Source process | `sample2.exe` |
| Destination IP | `154[.]35[.]10[.]113` |
| Destination port | TCP 4444 |
| Protocol | HTTP |
| HTTP method | GET |
| URI path | `/uvLk8YI32` |

A separate DNS observation showed `emudyn[.]bresonicz[.]info` resolving to `62[.]123[.]140[.]9`. Do not assume this address is the same endpoint as `154[.]35[.]10[.]113`.

## Detection logic

Alert when an endpoint makes an outbound connection to the identified destination over TCP port 4444.

| Field | Detection condition |
|---|---|
| Event source | Sysmon event logs |
| Event category | Network connections |
| Destination IP | `154[.]35[.]10[.]113` |
| Destination port | `4444` |
| Protocol | TCP |
| Severity | High |
| ATT&CK context | Investigate possible command and control |

For broader coverage, monitor unusual outbound connections to uncommon ports and correlate them with process execution and destination reputation.

## Example Sigma-style rule

```yaml
title: Suspicious Outbound Connection to TCP 4444
id: sample2-network-connection-001
status: experimental
description: Detects outbound network connections to a suspicious destination over TCP port 4444.
logsource:
  product: windows
  category: network_connection
detection:
  selection:
    DestinationIp: '154.35.10.113'
    DestinationPort: 4444
  condition: selection
falsepositives:
  - Authorized penetration testing
  - Approved remote administration tools
level: high
tags:
  - attack.command_and_control
```

**Note:** This is an illustrative Sigma-style rule. Validate field names against your Sysmon and SIEM schema. Sysmon Event ID 3 records network connections, but HTTP methods and URI paths need proxy or web gateway telemetry.

## MITRE ATT&CK context

| Tactic / technique | Relevance |
|---|---|
| TA0011 Command and Control | Investigative context for suspicious external communication |
| T1071.001 Web Protocols | Candidate mapping, because HTTP communication was observed |

The port number and HTTP request alone do not prove a specific command-and-control technique.

## Investigation and response

When the alert triggers:

1. Identify the source host and logged-in user.
2. Identify the process that started the connection.
3. Capture the process path, PID and parent process.
4. Review related DNS and proxy activity.
5. Search for the sample's SHA256 hash.
6. Check for suspicious child processes and persistence mechanisms.
7. Escalate confirmed malicious activity under the incident response process.

## Detection limitations

- TCP port 4444 can be used by legitimate tools and penetration testing.
- A network connection does not prove successful remote access.
- IP-based rules go out of date if the attacker's infrastructure changes.
- HTTP request paths need suitable web or proxy telemetry.
- Correlating endpoint and DNS data improves confidence.

## Conclusion

The rule targets suspicious outbound communication to `154[.]35[.]10[.]113` over TCP port 4444. Combining network telemetry with process information and host investigation gives a stronger basis for spotting malicious activity and reduces false positives.
