# Sample 1: Phishing Detection and Incident Response

**Scenario:** Phishing email with a malicious attachment
**Framework:** Pyramid of Pain, incident response lifecycle
**MITRE ATT&CK (candidate):** T1566, T1566.001, T1204.002
**Related:** [Investigation write-up](analysis.md)

## Detection objective

Develop a layered detection and response approach for phishing emails that carry malicious attachments.

The investigation began with verifying and blocking the attachment's SHA-1 hash. The attacker's later adaptations showed the limits of relying only on static indicators.

## Detection strategy (Pyramid of Pain)

| Level | Detection approach | Defensive control |
|---|---|---|
| Hash values | Identify known malicious file hashes | Endpoint protection and hash blocking |
| IP addresses | Detect connections to known malicious IPs | Firewall and network monitoring |
| Domain names | Identify suspicious domain communication | DNS filtering and threat intelligence |
| Network and host artifacts | Detect suspicious files, registry changes and connections | Sysmon, SIEM and EDR |
| Tools | Identify suspicious attacker utilities | Application control and endpoint monitoring |
| TTPs | Detect malicious execution and attack patterns | Behavioural analytics and MITRE ATT&CK mapping |

## Incident response workflow

### 1. Identification

- Identify the suspicious email
- Examine the sender, subject and attachment
- Preserve relevant email evidence
- Record the attachment's file hashes

### 2. Analysis

- Examine the attachment in a controlled environment
- Verify its SHA-1 hash against the investigation documentation
- Review available threat intelligence
- Identify related network and host indicators

### 3. Containment

- Block the documented SHA-1 hash
- Identify potentially affected endpoints
- Apply network blocks to confirmed malicious indicators
- Quarantine suspicious email messages and attachments

### 4. Eradication

- Remove confirmed malicious files
- Investigate suspicious processes and persistence mechanisms
- Remove malicious artifacts where identified
- Verify endpoint security controls

### 5. Recovery

- Restore affected systems where necessary
- Verify endpoint protection is operational
- Monitor endpoints for repeated suspicious activity
- Confirm that security controls remain effective

### 6. Lessons learned

- Review why the initial hash block was insufficient
- Identify opportunities for stronger behavioural detection
- Improve email security and endpoint monitoring
- Update detection rules based on the findings

## Recommended security monitoring

| Security control | Purpose |
|---|---|
| Email security gateway | Detect suspicious emails and attachments |
| Antivirus / EDR | Identify malicious files and suspicious execution |
| SIEM | Correlate security events |
| DNS filtering | Identify and restrict malicious domains |
| Firewall | Monitor and restrict suspicious network traffic |
| Sysmon | Collect Windows endpoint telemetry |
| Threat intelligence | Enrich and verify indicators |

## MITRE ATT&CK alignment

| Technique | Relevance |
|---|---|
| T1566 Phishing | Initial email-based delivery |
| T1566.001 Spearphishing Attachment | Applies if the email was targeted and carried the malicious attachment |
| T1204.002 Malicious File | Applies if a user executed the attachment |

These mappings must be validated against the original investigation evidence.

## Detection limitations

- File hashes change when malware is modified
- IP addresses and domains change as attackers adapt their infrastructure
- Legitimate tools can be abused by threat actors
- Behavioural detections need the right telemetry and tuning
- No single detection method gives complete protection

## Conclusion

Effective phishing defence needs more than blocking a single file hash. Combining email security, threat intelligence, endpoint monitoring, network controls and behaviour-based detection gives a more resilient approach. The Pyramid of Pain is a useful framework for moving from basic IOC blocking towards detecting attacker behaviour.
