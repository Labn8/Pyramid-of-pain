\# Sample 2 – Malware Analysis Report



\## 1. Sample Information



| Attribute | Details |

|---|---|

| Sample name | sample2.exe |

| SHA256 | `d576245e85e6b752b2fdffa43abaab1b2e1383556b0169fd04924d6cebc1cdf9` |

| Detection label | Trojan.Metasploit.A |

| Analysis platform | PicoSecure |

| Analysis type | Behavioural and network analysis |



\## 2. Executive Summary



The investigation identified `sample2.exe` as a suspicious executable associated with the detection label `Trojan.Metasploit.A`.



The analysis reported an outbound connection to an external IP address over TCP port 4444, alongside HTTP communication and host reconnaissance activity.



These findings are consistent with possible remote-access or command-and-control behaviour. Further investigation is required to establish the full capabilities and impact of the sample.



\## 3. Malware Identification



\- Sample: `sample2.exe`

\- Detection: `Trojan.Metasploit.A`

\- Metasploit-related detection reported by the sandbox.

\- SHA256: `d576245e85e6b752b2fdffa43abaab1b2e1383556b0169fd04924d6cebc1cdf9`



The detection label is a classification result. It does not independently prove that a successful remote session was established.



\## 4. Network Analysis



\### Observed external communication



| Indicator | Value |

|---|---|

| Destination IP | `154.35.10.113` |

| Destination port | TCP 4444 |

| Protocol | HTTP |

| HTTP request | `GET /uvLk8YI32` |

| URL | `http://154.35.10.113:4444/uvLk8YI32` |



\### DNS activity



| Indicator | Value |

|---|---|

| Domain | `emudyn.bresonicz.info` |

| Resolved IP | `62.123.140.9` |



The available evidence identifies these indicators separately. It does not establish that `62.123.140.9` and `154.35.10.113` served the same role.



\### Additional network activity



The sandbox also recorded connections to:



\- `40.97.128.3:443`

\- `40.97.128.4:443`



These addresses were associated with Microsoft services in the report. They should not be classified as malicious based on this evidence alone.



\## 5. Host Reconnaissance



The sample exhibited activity involving:



\- Reading the Windows Machine GUID.

\- Checking Local Security Authority (LSA) protection.

\- Reading the computer name.

\- Checking supported system languages.



This behaviour is consistent with host and environment discovery.



\## 6. MITRE ATT\&CK Mapping



| Tactic | Technique | Relevance |

|---|---|---|

| TA0007 – Discovery | T1082 – System Information Discovery | Reading host information |

| TA0011 – Command and Control | T1071.001 – Web Protocols (candidate) | HTTP communication observed |



The TCP port 4444 connection is suspicious, but a port number alone does not establish a specific Metasploit technique or prove successful command-and-control activity.



\## 7. Indicators of Compromise



\- SHA256: `d576245e85e6b752b2fdffa43abaab1b2e1383556b0169fd04924d6cebc1cdf9`

\- External IP: `154.35.10.113`

\- Destination port: TCP 4444

\- HTTP path: `/uvLk8YI32`

\- Domain: `emudyn.bresonicz.info`

\- DNS-resolved IP: `62.123.140.9`



\## 8. Recommended Defensive Actions



1\. Search endpoint telemetry for the sample's SHA256 hash.

2\. Investigate outbound connections to `154.35.10.113:4444`.

3\. Review DNS and proxy logs for `emudyn.bresonicz.info`.

4\. Identify the process responsible for suspicious network activity.

5\. Inspect related process creation and persistence events.

6\. Apply containment and blocking measures where malicious activity is confirmed.



\## 9. Conclusion



Sample 2 demonstrated suspicious outbound network communication and host reconnaissance behaviour.



The reported `Trojan.Metasploit.A` classification and connection to TCP port 4444 warrant further investigation. The available evidence supports a suspected malicious communication pattern but does not establish successful remote access or data exfiltration.

