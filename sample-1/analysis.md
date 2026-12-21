\# Sample 1 – Phishing Email Investigation: Applying the Pyramid of Pain



\## 1. Executive Summary



This investigation focused on a phishing email containing a suspicious attachment. The attachment was subjected to malware analysis, with file hashes verified to establish a unique identifier for the suspected malicious file.



The SHA-1 hash documented in the analysis report was blocked as an initial containment measure.



The exercise then demonstrated the Pyramid of Pain, illustrating how a threat actor can adapt when defenders block individual indicators of compromise (IOCs).



The investigation progressed through six levels, moving from hash-based blocking towards identifying attacker tools and tactics, techniques and procedures (TTPs).



\## 2. Initial Phishing Email Investigation



The investigation began with a suspicious email containing an attachment.



The primary objectives were:



\- Identify suspicious characteristics in the email.

\- Examine the attached file.

\- Verify the attachment's cryptographic hashes.

\- Identify indicators associated with the malicious activity.

\- Apply appropriate defensive controls.



The attachment was treated as potentially malicious and investigated in a controlled analysis environment.



\## 3. Malware Analysis and Hash Verification



The attachment underwent malware analysis, during which its file hashes were verified.



The SHA-1 hash recorded in the investigation documentation was subsequently blocked.



\### Initial defensive action



Blocking the SHA-1 hash prevented the identified file from being accepted by controls enforcing that block.



However, hash-based detection has an important limitation: even a small modification to a file can produce a different hash.



The threat actor's continued adaptation demonstrated why relying exclusively on file hashes is insufficient.



\## 4. Applying the Pyramid of Pain



The exercise demonstrated the progression through all six levels of the Pyramid of Pain.



\### Level 1 – Hash Values



\*\*Indicator:\*\* SHA-1 hash of the suspicious attachment.



\*\*Defensive action:\*\* The documented SHA-1 hash was blocked.



\*\*Threat actor adaptation:\*\* The attacker could modify the file, resulting in a different hash and potentially bypassing hash-based detection.



\*\*Defensive lesson:\*\* Hash blocking is useful for known samples but is not sufficient as a standalone detection strategy.



\### Level 2 – IP Addresses



\*\*Indicator:\*\* Suspicious IP addresses associated with the malicious activity.



\*\*Defensive action:\*\* Identify and block malicious destination IP addresses.



\*\*Threat actor adaptation:\*\* The attacker can change infrastructure or use alternative IP addresses.



\*\*Defensive lesson:\*\* Correlate IP indicators with DNS, network and endpoint telemetry rather than relying exclusively on IP blocking.



\### Level 3 – Domain Names



\*\*Indicator:\*\* Domains associated with suspicious infrastructure.



\*\*Defensive action:\*\* Identify and block malicious domains through DNS filtering and other network security controls.



\*\*Threat actor adaptation:\*\* The attacker can register or use alternative domains.



\*\*Defensive lesson:\*\* Domain-based detections should be supported by threat intelligence and behavioural monitoring.



\### Level 4 – Network and Host Artifacts



\*\*Indicators:\*\* Observable traces of malicious activity on endpoints and networks.



Examples include:



\- Suspicious file creation.

\- Registry modifications.

\- Unexpected processes.

\- Unusual outbound connections.

\- Suspicious command execution.



\*\*Defensive action:\*\* Develop detections using endpoint and network telemetry.



\*\*Defensive lesson:\*\* Host and network artefacts provide opportunities to detect activity even when file hashes, IP addresses or domains change.



\### Level 5 – Tools



\*\*Indicator:\*\* Tools used by the threat actor to conduct malicious activity.



\*\*Defensive action:\*\* Identify suspicious tools and monitor their execution and associated behaviours.



\*\*Threat actor adaptation:\*\* Attackers may replace or modify their tools.



\*\*Defensive lesson:\*\* Tool identification is valuable, but detections should also consider how tools are used.



\### Level 6 – Tactics, Techniques and Procedures (TTPs)



\*\*Indicator:\*\* The threat actor's methods and patterns of operation.



\*\*Defensive action:\*\* Develop behaviour-based detections aligned with recognised frameworks such as MITRE ATT\&CK.



\*\*Defensive lesson:\*\* TTP-based detection is generally more difficult for an attacker to evade than simply changing a hash, IP address or domain.



\## 5. Detection Engineering Opportunities



The investigation highlights several opportunities for improving defensive monitoring:



| Detection area | Recommended monitoring |

|---|---|

| Email security | Suspicious senders, links and attachments |

| File integrity | Known malicious file hashes |

| Network security | Unusual outbound connections |

| DNS security | Suspicious domain resolution |

| Endpoint security | Unexpected processes and file creation |

| Windows security | Suspicious registry modifications |

| Behavioural detection | Unusual execution and communication patterns |



\## 6. MITRE ATT\&CK Relevance



The exact ATT\&CK techniques depend on the behaviours observed in the original analysis.



Potential investigation areas include:



\- \*\*Initial Access:\*\* T1566 – Phishing.

\- \*\*Initial Access:\*\* T1566.001 – Spearphishing Attachment, if the email used a targeted attachment-based phishing technique.

\- \*\*Execution:\*\* T1204.002 – Malicious File, if a user executed the attachment.



These are candidate mappings. The email and attachment context alone does not establish that the attachment was executed or that subsequent techniques occurred.



\## 7. Key Lessons Learned



1\. Hash-based blocking is a useful initial defensive measure.

2\. Attackers can change file hashes to evade simple signature-based detection.

3\. IP and domain blocking provide additional defensive layers but can also be bypassed.

4\. Host and network artefacts provide more opportunities for behavioural detection.

5\. Understanding attacker tools helps defenders identify malicious activity.

6\. TTP-based detection provides a stronger foundation for resilient threat detection.

7\. Defence should combine IOC blocking, threat intelligence, endpoint monitoring and behavioural analytics.



\## 8. Conclusion



This investigation demonstrated the practical application of the Pyramid of Pain in responding to a phishing email containing a suspicious attachment.



The initial SHA-1 hash block provided a starting point for containment. The threat actor's subsequent adaptation illustrated the limitations of relying on individual indicators.



The exercise reinforced the importance of progressing towards detection of network and host artefacts, attacker tools and TTPs.



The central lesson is to move beyond identifying malicious files and towards understanding and detecting the behaviours used by threat actors.

