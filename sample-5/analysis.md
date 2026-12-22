# Sample 5: Network Traffic Analysis

**Sample:** `sample5.exe` and its child process `beacon.bat`
**Focus:** Outbound connections, repeated HTTP POST requests and possible command and control
**MITRE ATT&CK (candidate):** T1071.001, T1105
**Related:** [Beaconing detection rule](detection-rule.md)

> **Handling note:** Network indicators are defanged (`[.]` in place of `.`, `hxxp` in place of `http`) so they cannot be clicked or resolved by accident. Refang them only when searching your own logs.

## Investigation overview

This investigation examined suspicious network activity from `sample5.exe` and its child process `beacon.bat`. It focused on outbound connections, repeated HTTP POST requests and possible command-and-control communication.

## Network indicators

| Indicator | Value |
|---|---|
| Domain | `bababa10la[.]cn` |
| External IP | `51[.]102[.]10[.]19` |
| Port | 1382 |
| Additional ports | 80, 443 |
| ASN | XplorIta Cloud Services |

## Observed HTTP activity

| Step | Request | Notes |
|---|---|---|
| Initial | `GET hxxp://bababa10la[.]cn:1382/zz89j3uf` | First contact |
| Download | `GET hxxps://bababa10la[.]cn/beacon.bat` | Retrieval of the script |
| Repeated | `POST hxxps://bababa10la[.]cn/keep-alive?hostname=WK102` | Associated with `beacon.bat` (PID 1702) |

## Network behaviour

The supplied network logs showed repeated outbound connections from `10.10.15.12` to `51[.]102[.]10[.]19`:

| Characteristic | Value |
|---|---|
| Destination port | 443 |
| Connection size | 97 bytes |
| Frequency | Every 30 minutes |
| Duration | 09:00 to 21:00 |

The regular timing and consistent size are consistent with automated beaconing.

## Detection engineering

A behavioural detection rule was validated in PicoSecure. The full write-up is in [detection-rule.md](detection-rule.md).

| Field | Value |
|---|---|
| Log source | Sysmon event logs |
| Event category | Network connections |
| Remote IP | Any |
| Remote port | Any |
| Size | 97 bytes |
| Frequency | 1800 seconds |
| ATT&CK tactic | TA0011 Command and Control |

The rule focuses on communication characteristics rather than fixed network indicators.

## MITRE ATT&CK mapping

| Tactic / technique | Relevance |
|---|---|
| TA0011 Command and Control | Periodic outbound communication |
| T1071.001 Web Protocols | HTTP and HTTPS requests observed |
| T1105 Ingress Tool Transfer | Download of `beacon.bat` |

These are candidate mappings based on the observed network and download behaviour.

## Defensive recommendations

1. Investigate periodic outbound connections.
2. Correlate network events with process execution telemetry.
3. Review downloaded scripts and executable files.
4. Monitor unusual outbound HTTP and HTTPS communication.
5. Apply appropriate egress filtering.
6. Investigate suspicious beaconing patterns.

## What the evidence does not show

- Confirmed command-and-control activity
- The content and purpose of the repeated POST requests, which the supplied logs do not describe

## Conclusion

The investigation identified a regular outbound communication pattern consistent with beaconing. Behaviour-based detection is more resilient than blocking IP addresses and ports, which an attacker can change. Further endpoint and network evidence is needed to confirm malicious command-and-control activity.
