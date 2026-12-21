\# Lessons Learned – Malware Analysis \& Detection Engineering Lab



\## Overview



The six investigations in this project provided practical experience in malware analysis, threat detection, indicator identification, and defensive response.



The exercises demonstrated the importance of combining multiple detection approaches rather than relying on a single indicator.



\## Key Lessons from the Investigations



\### 1. Hash-Based Detection Has Limitations



Sample 1 demonstrated the value of verifying file hashes and blocking known malicious files.



However, hash-based detection can become ineffective when an attacker modifies a file. This highlighted the importance of progressing towards behavioural indicators and attacker techniques, as explored through the Pyramid of Pain.



\*\*Lesson:\*\* Detection strategies should evolve beyond file hashes to identify more persistent indicators of malicious activity.



\### 2. Network Indicators Require Context



Samples 2 and 3 demonstrated how suspicious external connections, unusual ports, DNS resolutions, and HTTP requests can provide valuable investigative evidence.



However, an unusual connection alone does not establish successful command-and-control communication or payload execution.



\*\*Lesson:\*\* Network indicators should be correlated with endpoint activity and other available evidence before reaching conclusions.



\### 3. Payload Delivery Is Not Proof of Execution



Sample 3 demonstrated suspicious payload download activity involving `backdoor.exe`.



A downloaded file does not automatically mean that the payload executed successfully or compromised the host.



\*\*Lesson:\*\* Distinguish between payload delivery, execution, and confirmed compromise.



\### 4. Monitor Security Configuration Changes



Sample 4 demonstrated an attempt to modify the Windows Defender real-time protection registry setting.



Registry monitoring can help identify attempts to weaken endpoint security controls.



\*\*Lesson:\*\* Security monitoring should include suspicious registry modifications and attempts to impair defensive tools.



\### 5. Recognise Periodic Network Behaviour



Sample 5 demonstrated repeated network connections at regular 30-minute intervals, with consistent connection sizes.



This pattern was consistent with beaconing behaviour and highlighted the value of analysing connection frequency and repetition.



\*\*Lesson:\*\* Detection engineering should consider traffic patterns and timing, not just individual IP addresses or domains.



\### 6. Process Behaviour Can Reveal Suspicious Activity



Sample 6 demonstrated suspicious command-shell activity and the creation of a file named `exfiltr8.log`.



This highlighted the importance of monitoring process creation, command-line arguments, parent-child relationships, and file activity.



The evidence suggested potential data staging, but did not independently prove successful data exfiltration.



\*\*Lesson:\*\* Process and command-line telemetry can provide valuable evidence of suspicious behaviour.



\## Cross-Investigation Lessons



Across the six investigations, several important principles emerged:



\- No single indicator is sufficient for every malware investigation.

\- Multiple sources of evidence improve detection confidence.

\- Behaviour-based detection can identify activity that hash-based detection may miss.

\- Network and endpoint evidence should be correlated.

\- Detection rules should be specific enough to reduce false positives.

\- MITRE ATT\&CK provides a useful framework for classifying observed adversary behaviour.

\- Investigation reports should clearly distinguish confirmed findings from hypotheses.

\- Detection logic should be tested and validated before operational deployment.



\## Applying the Pyramid of Pain



The Pyramid of Pain demonstrated that different indicators have different levels of difficulty for an attacker to change.



The investigations reinforced the value of moving beyond easily changed indicators, such as file hashes and IP addresses, towards behavioural indicators and adversary Tactics, Techniques, and Procedures (TTPs).



This supports the development of more resilient detection strategies.



\## Conclusion



These investigations strengthened practical skills in malware analysis, IOC extraction, network investigation, behavioural detection, and incident response.



The most important takeaway is that effective detection engineering requires evidence-based analysis, layered detection, continuous improvement, and an understanding of attacker behaviour.



