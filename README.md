\# Malware Analysis \& Detection Engineering Lab



\## Project Overview



This project documents practical malware investigation, network traffic analysis, endpoint behaviour analysis and detection engineering using malware sandbox reports and Windows event telemetry.



The objective is to identify suspicious activities, investigate indicators of compromise (IOCs), develop behavioural detection rules and map findings to the MITRE ATT\&CK framework.



\## Project Objectives



\- Analyse malware behaviour and execution patterns.

\- Identify suspicious network connections and communication patterns.

\- Investigate process creation and parent-child relationships.

\- Identify suspicious file and registry activities.

\- Develop and validate behavioural detection rules.

\- Map observed activities to MITRE ATT\&CK.

\- Document investigation findings and defensive recommendations.



\## Tools and Technologies



\- PicoSecure malware analysis environment

\- Sysmon event logging

\- Windows PowerShell

\- Git and GitHub

\- MITRE ATT\&CK Framework

\- Network traffic analysis

\- Sigma-style detection engineering



\## Investigations



| Sample | Investigation Focus | Key Finding |

|---|---|---|

| sample2.exe | Network indicators | Suspicious external communication |

| sample3.exe | Payload delivery | Download of backdoor.exe |

| sample4.exe | Defence evasion | Attempt to disable Windows Defender monitoring |

| sample5.exe | Network behaviour | Repeated 30-minute beaconing pattern |

| sample6.exe | Process execution and potential exfiltration | Suspicious cmd.exe activity and exfiltr8.log |



\## Detection Engineering



Detection rules were developed using behavioural indicators rather than relying exclusively on static indicators such as IP addresses and file hashes.



Examples include:



\- Periodic outbound network connections.

\- Suspicious process creation.

\- Command-shell execution.

\- Suspicious file activity.



\## MITRE ATT\&CK Mapping



Relevant techniques investigated include:



\- T1059.003 – Windows Command Shell

\- T1105 – Ingress Tool Transfer

\- T1071.001 – Web Protocols

\- T1562.001 – Impair Defenses: Disable or Modify Tools

\- TA0011 – Command and Control

\- TA0010 – Exfiltration



Mappings are based on observed behaviours and are documented with appropriate confidence levels.



\## Learning Outcomes



\- Malware behavioural analysis

\- Threat intelligence and IOC investigation

\- Network security monitoring

\- Endpoint detection and investigation

\- Detection rule development

\- MITRE ATT\&CK mapping

\- Technical documentation



\## Disclaimer



This repository is intended for educational and defensive cybersecurity research. Malware samples are not distributed. Findings are based on available analysis reports and should not be interpreted as proof of activity beyond the evidence documented.



\## Author



Brian Laban – Malware Analysis \& Detection Engineering

