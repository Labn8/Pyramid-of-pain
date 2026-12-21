\# Sample 2 – Suspicious Network Connection Detection



\## 1. Detection Objective



Identify suspicious outbound connections associated with potential Metasploit-related malware activity.



The investigation observed `sample2.exe` communicating with:



\- Destination IP: `154.35.10.113`

\- Destination port: TCP 4444

\- HTTP request: `GET /uvLk8YI32`



The sample was also associated with suspicious host reconnaissance behaviour.



\## 2. Observed Network Behaviour



| Field | Observed value |

|---|---|

| Source process | sample2.exe |

| Destination IP | 154.35.10.113 |

| Destination port | TCP 4444 |

| Protocol | HTTP |

| HTTP method | GET |

| URI path | /uvLk8YI32 |



The separate DNS observation for `emudyn.bresonicz.info` resolved to `62.123.140.9`. Do not assume this DNS address is the same endpoint as `154.35.10.113`.



\## 3. Detection Logic



Generate an alert when an endpoint establishes an outbound connection to the identified destination over TCP port 4444.



| Field | Detection condition |

|---|---|

| Event source | Sysmon Event Logs |

| Event category | Network Connections |

| Destination IP | `154.35.10.113` |

| Destination port | `4444` |

| Protocol | TCP |

| Severity | High |

| ATT\&CK context | Investigate possible Command and Control |



For broader detection, monitor unusual outbound connections to uncommon ports and correlate them with process execution and destination reputation.



\## 4. Example Sigma-Style Detection



```yaml

title: Suspicious Outbound Connection to TCP 4444

id: sample2-network-connection-001

status: experimental

description: Detects outbound network connections to a suspicious destination over TCP port 4444.

logsource:

&#x20;   product: windows

&#x20;   category: network\_connection

detection:

&#x20;   selection:

&#x20;       DestinationIp: '154.35.10.113'

&#x20;       DestinationPort: 4444

&#x20;   condition: selection

falsepositives:

&#x20;   - Authorized penetration testing

&#x20;   - Approved remote administration tools

level: high

tags:

&#x20;   - attack.command\_and\_control

```



\*\*Note:\*\* This is an illustrative Sigma-style rule. Validate field names against your Sysmon and SIEM schema. Sysmon Event ID 3 records network connections, but HTTP methods and URI paths require proxy or web gateway telemetry.



\## 5. MITRE ATT\&CK Context



\- \*\*TA0011 – Command and Control:\*\* Investigative context for suspicious external communication.

\- \*\*T1071.001 – Web Protocols:\*\* Candidate mapping because HTTP communication was observed.



The port number and HTTP request alone do not prove a specific command-and-control technique.



\## 6. Investigation and Response



When the alert triggers:



1\. Identify the source host and logged-in user.

2\. Identify the process initiating the connection.

3\. Capture the process path, PID and parent process.

4\. Review related DNS and proxy activity.

5\. Search for the sample's SHA256 hash.

6\. Check for suspicious child processes and persistence mechanisms.

7\. Escalate confirmed malicious activity under the incident response process.



\## 7. Detection Limitations



\- TCP port 4444 can be used by legitimate tools and penetration-testing activities.

\- A network connection does not prove successful remote access.

\- IP-based rules can become outdated if infrastructure changes.

\- HTTP request paths require suitable web or proxy telemetry.

\- Correlation with endpoint and DNS data improves detection confidence.



\## 8. Conclusion



The detection rule targets suspicious outbound communication to `154.35.10.113` over TCP port 4444.



Combining network telemetry with process information and host investigation provides a stronger basis for identifying potential malicious activity while reducing false positives.

