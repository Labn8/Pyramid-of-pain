# Sample 6: Detection Rule

**Scenario:** Command-shell activity linked to a suspicious file, `exfiltr8.log`
**Data source:** Sysmon process creation events (Event ID 1)
**Platform:** PicoSecure
**MITRE ATT&CK:** Exfiltration (selected in PicoSecure), T1059.003 Windows Command Shell
**Status:** Validated in PicoSecure
**Related:** [Malware investigation report](analysis.md)

## Detection objective

Identify suspicious Windows command-shell activity associated with `sample6.exe`.

## Detection configuration

| Field | Value |
|---|---|
| Log source | Sysmon event logs |
| Event category | Process creation |
| Process name | `cmd.exe` |
| Command line condition | Contains |
| Detection string | `exfiltr8.log` |
| ATT&CK mapping selected in PicoSecure | Exfiltration |

## Detection logic

Alert when a process creation event identifies `cmd.exe` and its command line contains the string `exfiltr8.log`.

### Example Sigma-style rule

```yaml
title: cmd.exe Command Line Referencing exfiltr8.log
id: sample6-cmd-exfiltr8-001
status: experimental
description: Detects cmd.exe process creation whose command line references exfiltr8.log.
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\cmd.exe'
    CommandLine|contains: 'exfiltr8.log'
  condition: selection
falsepositives:
  - Administrators or tests that deliberately use this file name
level: high
tags:
  - attack.exfiltration
  - attack.t1059.003
```

**Note:** This is an illustrative translation of the PicoSecure rule. Validate field names against your Sysmon and SIEM schema before deployment.

## Investigation rationale

The sample analysis identified three `cmd.exe` child processes and a suspicious file named `exfiltr8.log`. The rule uses this observed activity to identify related command-shell execution.

## Validation

**Status:** Successfully validated in PicoSecure.

## Limitations

- The available report does not give the original command-line arguments. The detection string is based on the observed filename and the successful PicoSecure validation.
- The rule does not independently prove successful data exfiltration.
- A filename is easy to change, so an attacker using a different name would not trigger the rule.

## Defensive value

This detection can support endpoint investigation by identifying command-shell activity linked to suspicious file operations.
