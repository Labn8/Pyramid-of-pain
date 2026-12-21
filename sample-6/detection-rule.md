\# Sample 6 – Detection Rule



\## Detection Objective



Identify suspicious Windows command-shell activity associated with sample6.exe.



\## Detection Configuration



| Field | Value |

|---|---|

| Log source | Sysmon Event Logs |

| Event category | Process Creation |

| Process name | cmd.exe |

| Command line condition | Contains |

| Detection string | exfiltr8.log |

| ATT\&CK mapping selected in PicoSecure | Exfiltration |



\## Detection Logic



Generate an alert when a process creation event identifies cmd.exe and its command line contains the string exfiltr8.log.



\## Investigation Rationale



The sample analysis identified three cmd.exe child processes and a suspicious file named exfiltr8.log.



The detection rule uses this observed activity to identify related command-shell execution.



\## Validation



Status: Successfully validated in PicoSecure.



\## Limitations



The available report does not provide the original command-line arguments. The detection string is therefore based on the observed filename and the successful PicoSecure challenge validation.



The rule does not independently prove successful data exfiltration.



\## Defensive Value



This detection can support endpoint investigation by identifying command-shell activity associated with suspicious file operations.



