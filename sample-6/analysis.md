\# Sample 6 – Malware Investigation Report



\## 1. Sample Information



| Attribute | Details |

|---|---|

| File name | sample6.exe |

| SHA256 | 853a41260626117512efaae7553514b5f96c43ca17440e3f9f2e83ab92463d1a |

| MD5 | fc20dd3e92d637cac866c00f26eeb28b |

| File size | 341.02 KB |

| Operating system | Windows 10 x64 |

| Analysis date | 5 September 2023 |



\## 2. Executive Summary



The investigation identified suspicious executable downloads, unusual outbound network communication and multiple command-shell processes launched by sample6.exe.



The analysis also identified a suspicious text file named exfiltr8.log created by a child cmd.exe process.



These behaviours indicate potential payload delivery, command execution and preparation for data exfiltration.



\## 3. Network Analysis



\*\*Identified domain:\*\* contr0l2hax.info



\*\*External IP:\*\* 182.44.41.12



| Port | Activity |

|---|---|

| 1499 | HTTP GET request |

| 80 | Network connection |

| 443 | HTTPS download request |



Observed HTTP requests:



\- GET http://contr0l2hax.info:1499/kwsx92la

\- GET https://contr0l2hax.info/sample6.exe



DNS resolution:



contr0l2hax.info → 182.44.41.12



\## 4. Process Analysis



The suspicious executable was launched from:



C:\\Users\\admin\\AppData\\Local\\Temp\\sample6.exe



Parent process: explorer.exe



PID: 8374



Three cmd.exe processes were observed as children of sample6.exe:



\- PID 3992

\- PID 1432

\- PID 2312



This indicates suspicious command-shell execution requiring further investigation.



\## 5. File Activity



A child process created the following file:



\- Filename: exfiltr8.log

\- Process: cmd.exe

\- PID: 2312

\- Location: %temp%\\exfiltr8.log

\- File type: Text



The filename suggests possible data staging or exfiltration activity. Actual data exfiltration was not established by the available evidence.



\## 6. Host Reconnaissance



The sample performed the following activities:



\- Read the Windows Machine GUID.

\- Checked LSA protection.

\- Read the computer name.

\- Checked supported system languages.



These activities may assist malware in profiling the compromised host.



\## 7. MITRE ATT\&CK Mapping



| Tactic / Technique | Mapping |

|---|---|

| Execution | T1059.003 – Windows Command Shell |

| Exfiltration | TA0010 – Exfiltration (potential objective, not confirmed) |

| Command and Control | TA0011 – Command and Control (investigate further) |



\## 8. Recommended Defensive Actions



1\. Investigate and contain the suspicious executable.

2\. Review process creation logs for cmd.exe activity.

3\. Examine exfiltr8.log for sensitive information.

4\. Investigate outbound connections to the identified domain and IP.

5\. Review endpoint telemetry for additional suspicious child processes.

6\. Preserve relevant evidence for incident response.



\## 9. Conclusion



Sample6.exe demonstrates suspicious network activity, executable download behaviour and command-shell execution.



The creation of exfiltr8.log raises concerns about possible data staging. Additional evidence is required to confirm whether information was successfully exfiltrated.



The investigation demonstrates the importance of correlating network, process and file activity during malware analysis.



