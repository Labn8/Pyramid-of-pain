# Lessons Learned: Malware Analysis & Detection Engineering Lab

## Overview

The six investigations in this project gave practical experience in malware analysis, threat detection, indicator identification and defensive response.

They showed the importance of combining several detection approaches rather than relying on a single indicator.

## Lessons by investigation

| Sample | What it showed | Lesson |
|---|---|---|
| [1](sample-1/analysis.md) | Verifying and blocking a file hash works for a known file, but fails once an attacker modifies it | Detection should move beyond file hashes to more persistent indicators, as the Pyramid of Pain describes |
| [2](sample-2/analysis.md) and [3](sample-3/analysis.md) | Suspicious external connections, unusual ports, DNS resolutions and HTTP requests give useful evidence, but an unusual connection alone does not establish command and control | Correlate network indicators with endpoint activity and other evidence before reaching conclusions |
| [3](sample-3/analysis.md) | A suspicious download of `backdoor.exe` does not mean the payload ran or compromised the host | Distinguish between payload delivery, execution and confirmed compromise |
| [4](sample-4/analysis.md) | An attempt to change the Windows Defender real-time protection registry setting | Monitor registry changes and attempts to impair defensive tools |
| [5](sample-5/analysis.md) | Repeated connections at regular 30-minute intervals with consistent sizes, consistent with beaconing | Consider traffic patterns and timing, not just individual IPs or domains |
| [6](sample-6/analysis.md) | Suspicious command-shell activity and a file named `exfiltr8.log`, suggesting possible data staging but not proving exfiltration | Process and command-line telemetry, including parent-child relationships and file activity, gives valuable evidence of suspicious behaviour |

## Cross-investigation lessons

- No single indicator is enough for every malware investigation.
- Multiple sources of evidence improve detection confidence.
- Behaviour-based detection can find activity that hash-based detection misses.
- Network and endpoint evidence should be correlated.
- Detection rules should be specific enough to reduce false positives.
- MITRE ATT&CK is a useful framework for classifying observed adversary behaviour.
- Reports should clearly separate confirmed findings from hypotheses.
- Detection logic should be tested and validated before operational deployment.

## Applying the Pyramid of Pain

Different indicators are different levels of difficulty for an attacker to change. The investigations reinforced the value of moving beyond easily changed indicators, such as file hashes and IP addresses, towards behavioural indicators and adversary tactics, techniques and procedures (TTPs). This supports more resilient detection strategies.

## Conclusion

These investigations strengthened practical skills in malware analysis, IOC extraction, network investigation, behavioural detection and incident response.

The most important takeaway is that effective detection engineering needs evidence-based analysis, layered detection, continuous improvement and an understanding of attacker behaviour.
