\# Sample 3 – Payload Download Detection



\## 1. Detection Objective



Detect suspicious executable downloads from external hosts, particularly when an endpoint retrieves an unexpected file such as `backdoor.exe`.



The investigation identified HTTP requests involving:



\- Domain: `emudyn.bresonicz.info`

\- IP address: `62.123.140.9`

\- Downloaded file: `backdoor.exe`

\- Destination ports: TCP 80 and TCP 1337



\## 2. Observed Behaviour



The sample generated the following HTTP requests:



\- `http://emudyn.bresonicz.info:1337/kzn293la`

\- `http://emudyn.bresonicz.info/backdoor.exe`



The report also recorded DNS resolution of `emudyn.bresonicz.info` to `62.123.140.9`.



This activity is consistent with downloading an additional executable payload.



\## 3. Detection Logic



Generate an alert when an endpoint downloads an executable from an unusual or untrusted external destination.



| Field | Detection condition |

|---|---|

| Event source | Proxy, web gateway or network telemetry |

| HTTP method | GET |

| URI or filename | Contains `backdoor.exe` |

| Destination domain | `emudyn.bresonicz.info` |

| Destination IP | `62.123.140.9` |

| Destination port | TCP 80 |

| Severity | High |



The specific indicators above are useful for this investigation. A production detection should also identify suspicious executable downloads from other destinations.



\## 4. Example Sigma-Style Detection



```yaml

title: Suspicious Executable Download

id: sample3-payload-download-001

status: experimental

description: Detects executable downloads from suspicious external destinations.

logsource:

&#x20;   category: proxy

detection:

&#x20;   selection:

&#x20;       c-uri|contains: 'backdoor.exe'

&#x20;       cs-method: 'GET'

&#x20;   condition: selection

falsepositives:

&#x20;   - Authorized software downloads

&#x20;   - Legitimate administrative activity

level: high

tags:

&#x20;   - attack.command\_and\_control

&#x20;   - attack.t1105

```



\*\*Note:\*\* This is an illustrative Sigma-style rule. Proxy log field names vary between products. Validate the schema and field mappings before deployment. The rule requires proxy or web gateway telemetry; Sysmon Event ID 3 alone cannot identify HTTP methods or URI paths.



\## 5. MITRE ATT\&CK Mapping



\- \*\*TA0011 – Command and Control\*\*

\- \*\*T1105 – Ingress Tool Transfer:\*\* Relevant to the observed retrieval of an additional executable payload.

\- \*\*T1071.001 – Web Protocols:\*\* Candidate mapping for the observed HTTP communication.



These mappings describe observed behaviour and do not independently prove successful execution or an established C2 channel.



\## 6. Investigation and Response



When an alert triggers:



1\. Identify the source endpoint and logged-in user.

2\. Determine which process initiated the download.

3\. Capture the downloaded file and calculate its SHA256 hash.

4\. Review DNS, proxy and firewall logs.

5\. Check whether the file was executed.

6\. Inspect subsequent process creation and outbound connections.

7\. Escalate confirmed malicious activity according to incident response procedures.



\## 7. Detection Limitations



\- Network connection logs alone may not reveal the requested filename.

\- Encrypted HTTPS traffic may require proxy inspection or endpoint telemetry.

\- Legitimate software downloads can trigger similar detections.

\- A download does not prove that the file executed.



\## 8. Conclusion



The investigation provides an opportunity to detect suspicious executable downloads using proxy and endpoint telemetry.



Correlating web requests, process creation and file activity can help identify payload delivery and distinguish suspicious downloads from legitimate software activity.



