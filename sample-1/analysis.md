# Sample 1: Phishing Email Investigation (Pyramid of Pain)

**Scenario:** Phishing email with a suspicious attachment
**Framework:** Pyramid of Pain
**MITRE ATT&CK (candidate):** T1566, T1566.001, T1204.002
**Environment:** Controlled analysis environment

## Executive summary

This investigation focused on a phishing email containing a suspicious attachment. The attachment was analysed and its file hashes verified, giving a unique identifier for the suspected malicious file.

The SHA-1 hash documented in the analysis report was blocked as an initial containment measure. The exercise then used the Pyramid of Pain to show how a threat actor can adapt when defenders block individual indicators of compromise (IOCs), moving through six levels from hash-based blocking towards attacker tools and tactics, techniques and procedures (TTPs).

## Objectives

- Identify suspicious characteristics in the email
- Examine the attached file
- Verify the attachment's cryptographic hashes
- Identify indicators associated with the malicious activity
- Apply appropriate defensive controls

The attachment was treated as potentially malicious and investigated in a controlled analysis environment.

## Malware analysis and hash verification

The attachment underwent malware analysis, during which its file hashes were verified. The SHA-1 hash recorded in the investigation documentation was then blocked.

**Effect of the block:** controls enforcing it would no longer accept that exact file.

**Limitation:** even a small modification to a file produces a different hash. The threat actor's continued adaptation showed why relying only on file hashes is not enough.

## Applying the Pyramid of Pain

| Level | Indicator | Defensive action | Attacker adaptation | Lesson |
|---|---|---|---|---|
| 1. Hash values | SHA-1 hash of the attachment | Block the documented SHA-1 hash | Modify the file to get a new hash | Useful for known samples, not enough on its own |
| 2. IP addresses | Suspicious IPs tied to the activity | Identify and block malicious destination IPs | Change infrastructure or use other IPs | Correlate IPs with DNS, network and endpoint telemetry |
| 3. Domain names | Domains tied to suspicious infrastructure | Block through DNS filtering and network controls | Register or use other domains | Support domain detections with threat intelligence and behavioural monitoring |
| 4. Network and host artifacts | Observable traces on endpoints and networks | Build detections from endpoint and network telemetry | – | Artifacts still give detection opportunities when hashes, IPs or domains change |
| 5. Tools | Tools used to carry out the activity | Identify suspicious tools and monitor their execution | Replace or modify tools | Detect how tools are used, not just which tools |
| 6. TTPs | The actor's methods and patterns | Build behaviour-based detections aligned to MITRE ATT&CK | – | Harder to evade than changing a hash, IP or domain |

**Level 4 examples:** suspicious file creation, registry modifications, unexpected processes, unusual outbound connections and suspicious command execution.

## Detection engineering opportunities

| Detection area | Recommended monitoring |
|---|---|
| Email security | Suspicious senders, links and attachments |
| File integrity | Known malicious file hashes |
| Network security | Unusual outbound connections |
| DNS security | Suspicious domain resolution |
| Endpoint security | Unexpected processes and file creation |
| Windows security | Suspicious registry modifications |
| Behavioural detection | Unusual execution and communication patterns |

## MITRE ATT&CK relevance

The exact techniques depend on the behaviours observed in the original analysis. Candidate mappings:

| Tactic | Technique | Condition |
|---|---|---|
| Initial Access | T1566 Phishing | Phishing email received |
| Initial Access | T1566.001 Spearphishing Attachment | Targeted, attachment-based phishing |
| Execution | T1204.002 Malicious File | A user executed the attachment |

These are candidates only. The email and attachment context alone does not establish that the attachment was executed or that later techniques occurred.

## Key lessons

1. Hash-based blocking is a useful first defensive measure.
2. Attackers can change file hashes to evade simple signature-based detection.
3. IP and domain blocking add defensive layers but can also be bypassed.
4. Host and network artifacts offer more opportunities for behavioural detection.
5. Understanding attacker tools helps defenders spot malicious activity.
6. TTP-based detection is a stronger foundation for resilient detection.
7. Defence should combine IOC blocking, threat intelligence, endpoint monitoring and behavioural analytics.

## Conclusion

The initial SHA-1 hash block gave a starting point for containment, and the attacker's adaptation showed the limits of relying on individual indicators. The central lesson is to move beyond identifying malicious files and towards understanding and detecting the behaviours threat actors use.
