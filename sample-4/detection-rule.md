# Sample 4: Windows Defender Evasion Detection Rule

**Scenario:** Malware disabling Defender real-time protection through the registry
**Data source:** Sysmon Event ID 13 (Registry value set)
**MITRE ATT&CK:** TA0005 Defense Evasion, T1562.001 Impair Defenses: Disable or Modify Tools
**Related:** [Malware analysis report](analysis.md)

## Detection objective

Detect suspicious attempts to weaken Windows Defender real-time protection through registry modification.

In the investigation, `sample4.exe` (PID 3806) wrote this registry value:

```
HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection\DisableRealtimeMonitoring
```

The recorded value was `1`.

## Detection logic

Alert when a process modifies the Windows Defender real-time protection registry setting.

| Field | Detection condition |
|---|---|
| Event category | Registry modification |
| Registry path | `HKLM\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection` |
| Registry value | `DisableRealtimeMonitoring` |
| Registry data | `1` |
| Severity | High |
| ATT&CK tactic | TA0005 Defense Evasion |
| ATT&CK technique | T1562.001 Impair Defenses: Disable or Modify Tools |

## Sysmon telemetry

Relevant Sysmon registry event IDs:

| Event ID | Meaning |
|---|---|
| 12 | Registry object created or deleted |
| 13 | Registry value set |
| 14 | Registry object renamed |

Event ID 13 is the most relevant here, because it records registry value changes.

## Example Sigma-style rule

```yaml
title: Windows Defender Real-Time Protection Registry Modification
id: sample4-defender-registry-001
status: experimental
description: Detects attempts to modify Windows Defender real-time protection settings.
logsource:
  product: windows
  category: registry_set
detection:
  selection:
    TargetObject|endswith: '\Windows Defender\Real-Time Protection\DisableRealtimeMonitoring'
    Details: 'DWORD (0x00000001)'
  condition: selection
falsepositives:
  - Authorized security administration
  - Approved endpoint security configuration changes
level: high
tags:
  - attack.defense_evasion
  - attack.t1562.001
```

**Note:** This is an illustrative Sigma-style rule. Validate field names and registry data formatting against the actual Sysmon event schema and your SIEM before deployment.

## Investigation and response

When the rule triggers:

1. Identify the process that modified the registry.
2. Capture the process name, PID, parent process and executable path.
3. Check whether the change was authorised.
4. Verify the actual Windows Defender real-time protection status.
5. Review related process creation and network events.
6. Investigate any downloaded executable files.
7. Escalate confirmed unauthorised changes under incident response procedures.

## Detection limitations

- A registry modification does not prove that Windows Defender was successfully disabled.
- Legitimate administrative tools may modify the same setting.
- Registry telemetry should be correlated with Defender operational logs and endpoint security status.
- Registry monitoring must be enabled and correctly configured for the relevant events to be collected.
- Where Tamper Protection is enabled, Windows may block or revert the change, so check the actual protection status.

## Conclusion

This detection focuses on attempts to weaken Windows Defender real-time protection through registry modification. The observed activity is a useful detection opportunity for defence evasion. Correlating it with process, network and endpoint security telemetry improves confidence and helps separate malicious activity from authorised administration.
