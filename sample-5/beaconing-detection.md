\# Sample 5 – Beaconing Detection



\## 1. Detection Objective



Identify repeated outbound network connections that may indicate automated beaconing or command-and-control (C2)-like communication.



The investigation identified repeated connections from internal host `10.10.15.12` to external IP `51.102.10.19` over TCP port `443`.



\## 2. Observed Behaviour



The network logs showed:



\- Destination IP: `51.102.10.19`

\- Destination port: `443`

\- Connection size: `97 bytes`

\- Connection interval: Every 30 minutes

\- Observation window: 09:00–21:00

\- Source host: `10.10.15.12`



The consistent interval and identical connection size are indicators of periodic network activity. This pattern is consistent with beaconing, although it does not independently confirm command-and-control activity.



\## 3. PicoSecure Detection Rule



The following behavioural rule was configured and successfully validated:



| Setting | Configuration |

|---|---|

| Log source | Sysmon Event Logs |

| Event category | Network Connections |

| Remote IP | Any |

| Remote Port | Any |

| Network size | 97 bytes |

| Frequency | 1800 seconds |

| ATT\&CK tactic | TA0011 – Command and Control |



\*\*Detection logic:\*\* Alert when a network connection matching the configured size occurs at the specified 30-minute frequency.



\## 4. MITRE ATT\&CK Mapping



\- \*\*TA0011 – Command and Control:\*\* The observed periodic outbound communication is consistent with possible C2 beaconing.

\- \*\*T1071.001 – Web Protocols:\*\* Candidate technique because the related sample activity used HTTP/HTTPS.

&#x20; 

These are investigative mappings, not proof that the external destination was operating as a C2 server.



\## 5. Detection Limitations



\- Sysmon Event ID 3 records network connection activity but does not provide HTTP request methods or URI paths.

\- Proxy or web gateway logs are needed to inspect HTTP POST requests and request paths.

\- A periodic connection alone can also result from legitimate scheduled activity.

\- The rule uses `Any` for remote IP and port, so it should be correlated with other telemetry to reduce false positives.



\## 6. Recommended Improvements



1\. Correlate network events with process creation events.

2\. Review DNS queries and destination reputation.

3\. Inspect proxy logs for repeated HTTP requests.

4\. Baseline normal scheduled network activity.

5\. Investigate the originating host and process before blocking destinations.



\## 7. Conclusion



The investigation identified a repeated 30-minute outbound connection pattern involving 97-byte communications to `51.102.10.19:443`. A behavioural detection rule was successfully validated in PicoSecure.



The findings are consistent with possible beaconing. Further endpoint and network investigation would be required to confirm malicious command-and-control activity.

