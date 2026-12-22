# Sample 5: Beaconing Detection

**Scenario:** Periodic outbound connections that may indicate command-and-control beaconing
**Data source:** Sysmon network connection events (Event ID 3)
**Platform:** PicoSecure
**MITRE ATT&CK:** TA0011 Command and Control, T1071.001 Web Protocols (candidate)

> **Handling note:** The external IP address is defanged (`[.]` in place of `.`). Refang it only when searching your own logs.

## Detection objective

Identify repeated outbound network connections that may indicate automated beaconing or command-and-control (C2) communication.

The investigation found repeated connections from internal host `10.10.15.12` to external IP `51[.]102[.]10[.]19` over TCP port 443.

## Observed behaviour

| Field | Value |
|---|---|
| Source host | `10.10.15.12` |
| Destination IP | `51[.]102[.]10[.]19` |
| Destination port | 443 |
| Connection size | 97 bytes |
| Connection interval | Every 30 minutes |
| Observation window | 09:00 to 21:00 |

The consistent interval and identical connection size indicate periodic network activity. This pattern is consistent with beaconing, but it does not on its own confirm command-and-control activity.

## PicoSecure detection rule

The following behavioural rule was configured and validated:

| Setting | Configuration |
|---|---|
| Log source | Sysmon event logs |
| Event category | Network connections |
| Remote IP | Any |
| Remote port | Any |
| Network size | 97 bytes |
| Frequency | 1800 seconds |
| ATT&CK tactic | TA0011 Command and Control |

**Detection logic:** alert when a network connection of the configured size recurs at the specified 30-minute frequency.

## MITRE ATT&CK mapping

| Tactic / technique | Relevance |
|---|---|
| TA0011 Command and Control | The periodic outbound communication is consistent with possible C2 beaconing |
| T1071.001 Web Protocols | Candidate technique, because the related sample activity used HTTP/HTTPS |

These are investigative mappings, not proof that the external destination was operating as a C2 server.

## Detection limitations

- Sysmon Event ID 3 records network connection activity but not HTTP request methods or URI paths.
- Proxy or web gateway logs are needed to inspect HTTP POST requests and request paths.
- A periodic connection can also come from legitimate scheduled activity.
- The rule uses `Any` for remote IP and port, so it should be correlated with other telemetry to reduce false positives.
- Matching an exact size and interval is easy to evade. An attacker can add jitter or padding to change both.

## Recommended improvements

1. Correlate network events with process creation events.
2. Review DNS queries and destination reputation.
3. Inspect proxy logs for repeated HTTP requests.
4. Baseline normal scheduled network activity.
5. Investigate the originating host and process before blocking destinations.

## Conclusion

The investigation identified a repeated 30-minute outbound pattern of 97-byte communications to `51[.]102[.]10[.]19:443`, and a behavioural rule was validated in PicoSecure. The findings are consistent with possible beaconing. Further endpoint and network investigation would be needed to confirm malicious command-and-control activity.
