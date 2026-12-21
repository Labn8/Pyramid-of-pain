\# Sample 4 – Malware Analysis Report



\## 1. Sample Information



| Attribute | Details |

|---|---|

| Sample name | sample4.exe |

| SHA256 | `a80cffb40cea83c1a20973a5b803828e67691f71f3c878edb5a139634d7dd422` |

| Analysis platform | PicoSecure |

| Analysis type | Static and dynamic behavioural analysis |



\## 2. Executive Summary



The investigation identified suspicious behaviour involving Windows Defender configuration changes and the downloading of an additional executable payload.



The sample attempted to modify the Windows Defender real-time protection registry setting and contacted an external domain to retrieve `backdoor.exe`.



These behaviours are consistent with defence evasion and payload delivery.



\## 3. Key Findings



\### A. Windows Defender Modification



The sandbox recorded a registry write by `sample4.exe` (PID 3806):



\- Registry path: `HKEY\_LOCAL\_MACHINE\\SOFTWARE\\Microsoft\\Windows Defender\\Real-Time Protection`

\- Value name: `DisableRealtimeMonitoring`

\- Value written: `1`

\- Operation: Registry write



This indicates an attempt to modify Windows Defender real-time protection. The registry event alone does not prove that Defender was successfully disabled.



\### B. Payload Download



The sample contacted the external domain `cranes0ft.iniware.xyz` and downloaded an executable named `backdoor.exe`.



Observed requests:



\- `http://cranes0ft.iniware.xyz:1337/ab9z83ja`

\- `http://cranes0ft.iniware.xyz/backdoor.exe`



\### C. Network Indicators



| Indicator | Observed value |

|---|---|

| Domain | `cranes0ft.iniware.xyz` |

| IP address | `102.23.20.118` |

| Port | TCP 1337 |

| Additional port | TCP 80 |

| Downloaded file | `backdoor.exe` |



DNS resolution associated the domain with `102.23.20.118`.



\## 4. Process and Registry Investigation



The registry modification was attributed to `sample4.exe`, PID 3806.



Other recorded registry activity included:



\- `explorer.exe` modifying `EnableBalloonTips`.

\- `notepad.exe` reading a `.txt` file association.



These events appear unrelated to the principal suspicious behaviour and should not automatically be classified as malicious.



\## 5. MITRE ATT\&CK Mapping



| Tactic | Technique | Relevance |

|---|---|---|

| TA0005 – Defense Evasion | T1562.001 – Impair Defenses: Disable or Modify Tools | Attempted modification of Windows Defender real-time protection |

| TA0011 – Command and Control | T1071.001 – Web Protocols (candidate) | HTTP communication observed; further evidence is needed to establish C2 |



The registry modification supports the defence-evasion mapping. The HTTP activity alone does not establish command-and-control behaviour.



\## 6. Indicators of Compromise (IOCs)



\- Domain: `cranes0ft.iniware.xyz`

\- IP address: `102.23.20.118`

\- Downloaded filename: `backdoor.exe`

\- Registry value: `DisableRealtimeMonitoring`

\- Registry data: `1`



\## 7. Recommended Defensive Actions



1\. Investigate endpoints that contacted the identified domain or IP.

2\. Review Windows Defender configuration and protection status.

3\. Inspect registry modification events for unauthorised changes.

4\. Search endpoint telemetry for `backdoor.exe`.

5\. Review outbound connections to the identified destination.

6\. Validate security controls before considering containment or blocking actions.



\## 8. Conclusion



Sample 4 demonstrated behaviour consistent with defence evasion through an attempted Windows Defender configuration change, alongside the retrieval of an additional executable payload.



The registry event confirms the attempted modification, but not successful disabling of protection. Further investigation of the downloaded payload and related endpoint activity is required to establish the full impact.

