# Sample 3: Payload Download Detection

**Scenario:** Malware downloading a second-stage executable over HTTP
**Data source:** Proxy, web gateway or network telemetry
**MITRE ATT&CK:** TA0011 Command and Control, T1105 Ingress Tool Transfer, T1071.001 Web Protocols (candidate)
**Related:** [Malware analysis report](analysis.md)

> **Handling note:** Network indicators are defanged (`[.]` in place of `.`, `hxxp` in place of `http`). Refang them only when searching your own logs.

## Detection objective

Detect suspicious executable downloads from external hosts, particularly when an endpoint retrieves an unexpected file such as `backdoor.exe`.

The investigation identified HTTP requests involving:

- domain `emudyn[.]bresonicz[.]info`
- IP address `62[.]123[.]140[.]9`
- downloaded file `backdoor.exe`
- destination ports TCP 80 and TCP 1337

## Observed behaviour

The sample made these HTTP requests:

- `hxxp://emudyn[.]bresonicz[.]info:1337/kzn293la`
- `hxxp://emudyn[.]bresonicz[.]info/backdoor.exe`

The report also recorded DNS resolution of `emudyn[.]bresonicz[.]info` to `62[.]123[.]140[.]9`. This activity is consistent with downloading an additional executable payload.

## Detection logic

Alert when an endpoint downloads an executable from an unusual or untrusted external destination.

| Field | Detection condition |
|---|---|
| Event source | Proxy, web gateway or network telemetry |
| HTTP method | GET |
| URI or filename | Contains `backdoor.exe` |
| Destination domain | `emudyn[.]bresonicz[.]info` |
| Destination IP | `62[.]123[.]140[.]9` |
| Destination port | TCP 80 |
| Severity | High |

These indicators are useful for this investigation. A production detection should also catch suspicious executable downloads from other destinations.

## Example Sigma-style rule

```yaml
title: Suspicious Executable Download
id: sample3-payload-download-001
status: experimental
description: Detects executable downloads from suspicious external destinations.
logsource:
  category: proxy
detection:
  selection:
    c-uri|contains: 'backdoor.exe'
    cs-method: 'GET'
  condition: selection
falsepositives:
  - Authorized software downloads
  - Legitimate administrative activity
level: high
tags:
  - attack.command_and_control
  - attack.t1105
```

**Note:** This is an illustrative Sigma-style rule. Proxy log field names vary between products, so validate the schema and field mappings before deployment. The rule needs proxy or web gateway telemetry. Sysmon Event ID 3 alone cannot identify HTTP methods or URI paths.

## MITRE ATT&CK mapping

| Tactic / technique | Relevance |
|---|---|
| TA0011 Command and Control | Context for the external communication |
| T1105 Ingress Tool Transfer | Retrieval of an additional executable payload |
| T1071.001 Web Protocols | Candidate mapping for the observed HTTP communication |

These mappings describe observed behaviour. They do not independently prove successful execution or an established command-and-control channel.

## Investigation and response

When an alert triggers:

1. Identify the source endpoint and logged-in user.
2. Determine which process started the download.
3. Capture the downloaded file and calculate its SHA256 hash.
4. Review DNS, proxy and firewall logs.
5. Check whether the file was executed.
6. Inspect subsequent process creation and outbound connections.
7. Escalate confirmed malicious activity under incident response procedures.

## Detection limitations

- Network connection logs alone may not reveal the requested filename.
- Encrypted HTTPS traffic may need proxy inspection or endpoint telemetry.
- Legitimate software downloads can trigger similar detections.
- A download does not prove that the file executed.

## Conclusion

The investigation shows how suspicious executable downloads can be detected with proxy and endpoint telemetry. Correlating web requests, process creation and file activity helps identify payload delivery and separate suspicious downloads from legitimate software activity.
