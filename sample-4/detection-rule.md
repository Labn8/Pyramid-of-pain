\# Sample 4 – Windows Defender Evasion Detection Rule



\## 1. Detection Objective



Detect suspicious attempts to weaken Windows Defender real-time protection through registry modifications.



The investigation observed `sample4.exe` (PID 3806) writing the following registry value:



`HKEY\_LOCAL\_MACHINE\\SOFTWARE\\Microsoft\\Windows Defender\\Real-Time Protection\\DisableRealtimeMonitoring`



The recorded value was `1`.



\## 2. Detection Logic



Generate an alert when a process modifies the Windows Defender real-time protection registry setting.



| Field | Detection condition |

|---|---|

| Event category | Registry Modification |

| Registry path | `HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Real-Time Protection` |

| Registry value | `DisableRealtimeMonitoring` |

| Registry data | `1` |

| Severity | High |

| ATT\&CK tactic | TA0005 – Defense Evasion |

| ATT\&CK technique | T1562.001 – Impair Defenses: Disable or Modify Tools |



\## 3. Sysmon Telemetry



Relevant Sysmon registry event IDs include:



\- \*\*Event ID 12:\*\* Registry object creation and deletion.

\- \*\*Event ID 13:\*\* Registry value set.

\- \*\*Event ID 14:\*\* Registry object renamed.



For this investigation, Event ID 13 is particularly relevant because it records registry value changes.



\## 4. Example Sigma-Style Detection



```yaml

title: Windows Defender Real-Time Protection Registry Modification

id: sample4-defender-registry-001

status: experimental

description: Detects attempts to modify Windows Defender real-time protection settings.

logsource:

&#x20;   product: windows

&#x20;   category: registry\_set

detection:

&#x20;   selection:

&#x20;       TargetObject|endswith: '\\Windows Defender\\Real-Time Protection\\DisableRealtimeMonitoring'

&#x20;       Details: 'DWORD (0x00000001)'

&#x20;   condition: selection

falsepositives:

&#x20;   - Authorized security administration

&#x20;   - Approved endpoint security configuration changes

level: high

tags:

&#x20;   - attack.defense\_evasion

&#x20;   - attack.t1562.001

```



\*\*Note:\*\* This is an illustrative Sigma-style rule. Validate field names and registry data formatting against the actual Sysmon event schema and your SIEM before deployment.



\## 5. Investigation and Response



When the rule triggers:



1\. Identify the process that modified the registry.

2\. Capture the process name, PID, parent process and executable path.

3\. Check whether the change was authorised.

4\. Verify the actual Windows Defender real-time protection status.

5\. Review related process creation and network events.

6\. Investigate any downloaded executable files.

7\. Escalate confirmed unauthorised changes according to incident response procedures.



\## 6. Detection Limitations



\- A registry modification does not prove that Windows Defender was successfully disabled.

\- Legitimate administrative tools may modify the same setting.

\- Registry telemetry should be correlated with Defender operational logs and endpoint security status.

\- Registry monitoring must be enabled and correctly configured for the relevant events to be collected.



\## 7. Conclusion



This detection focuses on identifying attempts to weaken Windows Defender real-time protection through registry modification.



The observed activity provides a useful detection opportunity for defence evasion. Correlation with process, network and endpoint security telemetry improves confidence and helps distinguish malicious activity from authorised administration.

