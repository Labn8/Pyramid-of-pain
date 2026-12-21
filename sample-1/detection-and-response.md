\# Sample 1 – Phishing Detection and Incident Response



\## 1. Detection Objective



Develop a layered detection and response approach for phishing emails containing malicious attachments.



The investigation began with verification and blocking of the attachment's SHA-1 hash. The subsequent attacker adaptations demonstrated the limitations of relying exclusively on static indicators.



\## 2. Detection Strategy Based on the Pyramid of Pain



| Level | Detection approach | Defensive control |

|---|---|---|

| Hash Values | Identify known malicious file hashes | Endpoint protection and hash blocking |

| IP Addresses | Detect connections to known malicious IPs | Firewall and network monitoring |

| Domain Names | Identify suspicious domain communication | DNS filtering and threat intelligence |

| Network/Host Artifacts | Detect suspicious files, registry changes and connections | Sysmon, SIEM and EDR |

| Tools | Identify suspicious attacker utilities | Application control and endpoint monitoring |

| TTPs | Detect malicious execution and attack patterns | Behavioural analytics and MITRE ATT\&CK mapping |



\## 3. Incident Response Workflow



\### Phase 1 – Identification



\- Identify the suspicious email.

\- Examine sender information, subject and attachment.

\- Preserve relevant email evidence.

\- Record the attachment's file hashes.



\### Phase 2 – Analysis



\- Examine the attachment in a controlled environment.

\- Verify its SHA-1 hash against the investigation documentation.

\- Review available threat intelligence.

\- Identify related network and host indicators.



\### Phase 3 – Containment



\- Block the documented SHA-1 hash.

\- Identify potentially affected endpoints.

\- Apply appropriate network blocks to confirmed malicious indicators.

\- Quarantine suspicious email messages and attachments.



\### Phase 4 – Eradication



\- Remove confirmed malicious files.

\- Investigate suspicious processes and persistence mechanisms.

\- Remove malicious artefacts where identified.

\- Verify endpoint security controls.



\### Phase 5 – Recovery



\- Restore affected systems where necessary.

\- Verify endpoint protection is operational.

\- Monitor endpoints for repeated suspicious activity.

\- Confirm that security controls remain effective.



\### Phase 6 – Lessons Learned



\- Review why the initial hash block was insufficient.

\- Identify opportunities for stronger behavioural detection.

\- Improve email security and endpoint monitoring.

\- Update detection rules based on investigation findings.



\## 4. Recommended Security Monitoring



| Security control | Purpose |

|---|---|

| Email security gateway | Detect suspicious emails and attachments |

| Antivirus / EDR | Identify malicious files and suspicious execution |

| SIEM | Correlate security events |

| DNS filtering | Identify and restrict malicious domains |

| Firewall | Monitor and restrict suspicious network traffic |

| Sysmon | Collect Windows endpoint telemetry |

| Threat intelligence | Enrich and verify indicators |



\## 5. Detection Limitations



\- File hashes change when malware is modified.

\- IP addresses and domains can change as attackers adapt their infrastructure.

\- Legitimate tools can be abused by threat actors.

\- Behavioural detections require appropriate telemetry and tuning.

\- No single detection method provides complete protection.



\## 6. MITRE ATT\&CK Alignment



Potential mapping:



\- \*\*T1566 – Phishing:\*\* Relevant to the initial email-based delivery.

\- \*\*T1566.001 – Spearphishing Attachment:\*\* Applicable if the email was targeted and contained the malicious attachment.

\- \*\*T1204.002 – Malicious File:\*\* Applicable if a user executed the attachment.



These mappings must be validated against the original investigation evidence.



\## 7. Conclusion



The investigation demonstrated why an effective phishing defence requires more than blocking a single file hash.



Combining email security, threat intelligence, endpoint monitoring, network controls and behaviour-based detection provides a more resilient defensive approach.



The Pyramid of Pain provides a useful framework for understanding how defenders can progress from basic IOC blocking towards detecting attacker behaviour.

