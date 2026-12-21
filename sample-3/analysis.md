\# Sample 3 – Malware Analysis Report



\## 1. Sample Information



| Attribute | Details |

|---|---|

| Sample name | sample3.exe |

| SHA256 | `acb9b1260bcd08a465f9f300ac463b9b1215c097ebe44610359bb80881fe6a05` |

| Analysis platform | PicoSecure |

| Analysis type | Behavioural and network analysis |



\## 2. Executive Summary



The investigation identified suspicious activity associated with `sample3.exe`, including downloading an additional executable payload named `backdoor.exe`.



The sample was identified as `Trojan.Metasploit.A` by the available analysis report. Network activity involved the domain `emudyn.bresonicz.info` and IP address `62.123.140.9`.



These findings are consistent with malicious payload delivery and possible remote access activity.



\## 3. Key Findings



\### A. Malware Identification



\- Sample: `sample3.exe`

\- Detection label: `Trojan.Metasploit.A`

\- Metasploit-related detection reported by the sandbox.



The detection label is an analysis result and should not be treated as independent proof of every capability associated with Metasploit.



\### B. Payload Download



The sample downloaded an executable named:



`backdoor.exe`



Observed HTTP requests:



\- `http://emudyn.bresonicz.info:1337/kzn293la`

\- `http://emudyn.bresonicz.info/backdoor.exe`



The download activity indicates an attempt to retrieve an additional executable payload.



\### C. Network Indicators



| Indicator | Value |

|---|---|

| Domain | `emudyn.bresonicz.info` |

| IP address | `62.123.140.9` |

| Port | TCP 1337 |

| Additional port | TCP 80 |

| Downloaded file | `backdoor.exe` |



DNS resolution associated `emudyn.bresonicz.info` with `62.123.140.9`.



The report also recorded communication with `40.97.128.4:443`, associated with Microsoft services. This connection should not be classified as malicious based on this evidence alone.



\## 4. Host Reconnaissance



The sample exhibited behaviour involving:



\- Reading the Windows Machine GUID.

\- Checking Local Security Authority (LSA) protection.

\- Reading the computer name.

\- Checking supported system languages.



These activities are consistent with host and environment discovery.



\## 5. MITRE ATT\&CK Mapping



| Tactic | Technique | Relevance |

|---|---|---|

| TA0007 – Discovery | T1082 – System Information Discovery | Reading host information |

| TA0007 – Discovery | T1016 – System Network Configuration Discovery (candidate) | Requires supporting network-configuration evidence |

| TA0011 – Command and Control | T1071.001 – Web Protocols (candidate) | HTTP communication observed |

| TA0011 – Command and Control | T1105 – Ingress Tool Transfer | Download of an additional executable payload |



These are candidate mappings based on observed behaviour. The available evidence does not establish that the downloaded payload executed successfully or that a persistent remote-control channel was established.



\## 6. Indicators of Compromise



\- SHA256: `acb9b1260bcd08a465f9f300ac463b9b1215c097ebe44610359bb80881fe6a05`

\- Domain: `emudyn.bresonicz.info`

\- IP address: `62.123.140.9`

\- Downloaded filename: `backdoor.exe`

\- HTTP port: 80

\- Additional communication port: 1337



\## 7. Recommended Defensive Actions



1\. Investigate endpoints that contacted the identified domain and IP.

2\. Search endpoint telemetry for `backdoor.exe`.

3\. Review process creation events around the download activity.

4\. Inspect DNS and proxy logs for related communication.

5\. Validate the downloaded file's hash and reputation.

6\. Apply containment measures if malicious activity is confirmed.



\## 8. Conclusion



Sample 3 exhibited suspicious network communication, host reconnaissance and the retrieval of an additional executable payload.



The findings support investigation of payload delivery and possible command-and-control activity. Further endpoint evidence is required to confirm execution, persistence or successful remote access.



