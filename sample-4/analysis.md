# Sample 4: Malware Analysis Report

**Sample:** `sample4.exe`
**Analysis type:** Static and dynamic behavioural analysis (PicoSecure sandbox)
**MITRE ATT&CK:** T1562.001, T1071.001 (candidate)

> **Handling note:** Network indicators are defanged (`[.]` in place of `.`, `hxxp` in place of `http`) so they cannot be clicked or resolved by accident. Refang them only when searching your own logs.

## Sample information

| Attribute | Details |
|---|---|
| Sample name | `sample4.exe` |
| SHA256 | `a80cffb40cea83c1a20973a5b803828e67691f71f3c878edb5a139634d7dd422` |
| Analysis platform | PicoSecure |
| Analysis type | Static and dynamic behavioural analysis |

## Executive summary

The investigation identified suspicious behaviour involving Windows Defender configuration changes and the download of an additional executable payload.

The sample attempted to change the Windows Defender real-time protection registry setting, and contacted an external domain to retrieve `backdoor.exe`. These behaviours are consistent with defence evasion and payload delivery.

## Key findings

### Windows Defender modification

The sandbox recorded a registry write by `sample4.exe` (PID 3806):

| Field | Value |
|---|---|
| Registry path | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection` |
| Value name | `DisableRealtimeMonitoring` |
| Value written | `1` |
| Operation | Registry write |

This indicates an attempt to modify Windows Defender real-time protection. The registry event alone does not prove that Defender was actually disabled.

### Payload download

The sample contacted the external domain `cranes0ft[.]iniware[.]xyz` and downloaded an executable named `backdoor.exe`. Observed requests:

- `hxxp://cranes0ft[.]iniware[.]xyz:1337/ab9z83ja`
- `hxxp://cranes0ft[.]iniware[.]xyz/backdoor.exe`

### Network indicators

| Indicator | Observed value |
|---|---|
| Domain | `cranes0ft[.]iniware[.]xyz` |
| IP address | `102[.]23[.]20[.]118` |
| Port | TCP 1337 |
| Additional port | TCP 80 |
| Downloaded file | `backdoor.exe` |

DNS resolution associated the domain with `102[.]23[.]20[.]118`.

### Similarities to Sample 3

Sample 4 also downloads a file named `backdoor.exe` over HTTP, with a request on TCP 1337 followed by a request on TCP 80, the same pattern as the [Sample 3 report](../sample-3/analysis.md). The domain and IP address differ. This suggests a similar delivery method, but it does not link the two samples to the same actor.

## Process and registry investigation

The registry modification was attributed to `sample4.exe`, PID 3806.

Other recorded registry activity:

- `explorer.exe` modifying `EnableBalloonTips`
- `notepad.exe` reading a `.txt` file association

These events appear unrelated to the main suspicious behaviour and should not automatically be classified as malicious.

## MITRE ATT&CK mapping

| Tactic | Technique | Relevance |
|---|---|---|
| TA0005 Defense Evasion | T1562.001 Impair Defenses: Disable or Modify Tools | Attempted change to Windows Defender real-time protection |
| TA0011 Command and Control | T1071.001 Web Protocols (candidate) | HTTP communication observed; more evidence is needed to establish command and control |

The registry modification supports the defence-evasion mapping. The HTTP activity alone does not establish command-and-control behaviour.

## Indicators of compromise

| Type | Value | Context |
|---|---|---|
| SHA256 | `a80cffb40cea83c1a20973a5b803828e67691f71f3c878edb5a139634d7dd422` | `sample4.exe` |
| Domain | `cranes0ft[.]iniware[.]xyz` | Payload host |
| IP address | `102[.]23[.]20[.]118` | Resolved address for the domain |
| Filename | `backdoor.exe` | Downloaded payload |
| Registry value | `DisableRealtimeMonitoring` | Defender real-time protection setting |
| Registry data | `1` | Value written |

## Recommended defensive actions

1. Investigate endpoints that contacted the identified domain or IP.
2. Review Windows Defender configuration and protection status.
3. Inspect registry modification events for unauthorised changes.
4. Search endpoint telemetry for `backdoor.exe`.
5. Review outbound connections to the identified destination.
6. Validate security controls before considering containment or blocking actions.

## What the evidence does not show

- That Windows Defender was successfully disabled
- That the downloaded payload executed
- That a command-and-control channel was established
- Malicious intent behind the `explorer.exe` and `notepad.exe` registry activity

## Conclusion

Sample 4 showed behaviour consistent with defence evasion through an attempted Windows Defender configuration change, alongside the retrieval of an additional executable payload. The registry event confirms the attempted modification but not that protection was disabled. Further investigation of the downloaded payload and related endpoint activity is needed to establish the full impact.
