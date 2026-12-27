# Week 3 documentation; SOC bootcamp with CCF

For this week, the focus was on simulating an RDP attack and post-exploitation lifecycle, monitoring the Windows endpoint with Wazuh SIEM, engineering custom detection rules, investigating the resulting alerts, and containing malicious bot activity using VirusTotal threat intelligence.

For my lab setup, here is the network architecture used for telemetry collection and alert generation:

![Fig 1: Network Architecture Diagram](https://cdn-images-1.medium.com/max/1200/1*el0YalM2hMJtCAh9wI504Q.png)
*Fig 1: Network Architecture Diagram*

I mapped the entire attack scenario out using the MITRE ATT&CK Navigator to visualize the tactics and techniques covered:

![Fig 2: MITRE ATT&CK Navigator](https://cdn-images-1.medium.com/max/800/1*ySSMTm-nqHsWbj2u3Mi_oQ.jpeg)
*Fig 2: MITRE ATT&CK Navigator*

Here is a breakdown of the selected techniques in the mapping:

![Fig 3: MITRE ATT&CK](https://cdn-images-1.medium.com/max/800/1*OrSZit20GDqnbdMFeUTORg.png)
*Fig 3: MITRE ATT&CK*

Having simulated the activity and configured the custom Wazuh rules, it is time to investigate and reconstruct the incident from the logs.

It started with an initial failed logon attempt detected against the target host:

![Fig 4a: First failed logon](https://cdn-images-1.medium.com/max/800/1*9JQDmGlAIjbL9wW_lOGczg.png)
*Fig 4a: First failed logon*

![Fig 4b: First failed logon](https://cdn-images-1.medium.com/max/800/1*gUq_JBvkFi7rO70mcA2hkg.png)
*Fig 4b: First failed logon*

This was followed by a burst of multiple failed logons, pointing to a brute-force attempt:

![Fig 5: Multiple failed logon](https://cdn-images-1.medium.com/max/800/1*yTzKMQGq-FaEFIkapcKSqg.png)
*Fig 5: Multiple failed logon*

Eventually, the attacker achieved an initial successful logon:

![Fig 6a: Initial success](https://cdn-images-1.medium.com/max/800/1*PxCOp5ozPUBs9-3tFYZpvg.png)
*Fig 6a: Initial success*

![Fig 6b: Initial success](https://cdn-images-1.medium.com/max/800/1*PvxW9sPmGo9VEktp3fAtAg.png)
*Fig 6b: Initial success*

From there, I reviewed all actions performed by the initial login session:

![Fig 7: All actions by initial login](https://cdn-images-1.medium.com/max/800/1*KOcWbGEZtgwH3rbL-GuAXQ.png)
*Fig 7: All actions by initial login*

Next, the attacker pivoted by logging into the `intern` account:

![Fig 8: Attacker login to intern account](https://cdn-images-1.medium.com/max/800/1*znme6DqR03PQ08D7rKsNKQ.png)
*Fig 8: Attacker login to intern account*

Shortly after, privilege escalation activity was observed as special privileges were assigned to the new logon session, triggering custom Wazuh **Rule `100102`**:

![Fig 9a: Privilege escalation](https://cdn-images-1.medium.com/max/800/1*9i5_pRFGDr_DSqWoJD0jpw.png)
*Fig 9a: Privilege escalation*

![Fig 9b: Special privilege to new logon](https://cdn-images-1.medium.com/max/800/1*Wry-ueVPfSFca-pCh5SK5g.png)
*Fig 9b: Special privilege to new logon*

![Fig 9c: Rule 100102](https://cdn-images-1.medium.com/max/800/1*xBNHiRCMif3CjCCZQdMvKA.png)
*Fig 9c: Rule 100102*

With elevated access, the attacker accessed sensitive files on the host:

![Fig 10: File access](https://cdn-images-1.medium.com/max/800/1*W9kKTDff8OgWt8zFQHlMIg.png)
*Fig 10: File access*

They then executed commands on the system, firing custom Wazuh **Rule `100105`**:

![Fig 11: Command executed](https://cdn-images-1.medium.com/max/800/1*8yFVUcdGgSXR2KDACEKpJA.png)
*Fig 11: Command executed*

![Fig 12: Alert fired for 100105](https://cdn-images-1.medium.com/max/800/1*PY-cmi-EG8EjKApWFOlYWA.png)
*Fig 12: Alert fired for 100105*

To cover their tracks, the attacker cleared the event logs:

![Fig 13: Logs cleared](https://cdn-images-1.medium.com/max/800/1*DMljAjh-mONx_jv3ndOSRg.png)
*Fig 13: Logs cleared*

Finally, automated bot activity was observed, checked against VirusTotal to confirm its malicious reputation, and blocked:

![Fig 14: Bot activity](https://cdn-images-1.medium.com/max/800/1*dCfbj0Pd5092lstrxnU1PA.png)
*Fig 14: Bot activity*

![Fig 15: VirusTotal output](https://cdn-images-1.medium.com/max/800/1*Gg7Vv80UUeIOocNunV99Og.png)
*Fig 15: VirusTotal output*

![Fig 16: Block malicious bot](https://cdn-images-1.medium.com/max/800/1*iTF-VGUCB6QgNJb7lQhmnw.png)
*Fig 16: Block malicious bot*

## Timeline reconstruction

| Timestamp / Phase | Event Description | Evidence / Rule Triggered | MITRE ATT&CK Tactic / Technique |
| :--- | :--- | :--- | :--- |
| **Phase 1: Reconnaissance & Brute Force** | First failed logon attempt detected against the target host, followed by a burst of multiple failed logons. | **Fig 4a, 4b, 5** (First failed logon & multiple failed logon alerts) | Credential Access — Brute Force (T1110) |
| **Phase 2: Initial Access** | Attacker successfully authenticates after repeated failures; subsequent actions tied to the initial session are logged. | **Fig 6a, 6b, 7** (Initial success & all actions by initial login) | Initial Access — Valid Accounts (T1078) |
| **Phase 3: Account Pivot** | Attacker logs into the `intern` account. | **Fig 8** (Attacker login to intern account) | Lateral Movement / Persistence — Valid Accounts (T1078) |
| **Phase 4: Privilege Escalation** | Special privileges assigned to the new logon session, indicating elevated access. | **Fig 9a, 9b, 9c** (Privilege escalation, special privilege to new logon, **Rule 100102**) | Privilege Escalation — Exploitation for Privilege Escalation / Valid Accounts (T1068 / T1078) |
| **Phase 5: Collection & Execution** | Sensitive file access observed, followed by command execution triggering a custom detection alert. | **Fig 10, 11, 12** (File access, command executed, **Rule 100105**) | Collection (T1005) & Execution — Command and Scripting Interpreter (T1059) |
| **Phase 6: Defense Evasion** | Windows Event / system logs cleared in an attempt to erase forensic artifacts. | **Fig 13** (Logs cleared) | Defense Evasion — Indicator Removal: Clear Windows Event Logs (T1070.001) |
| **Phase 7: External Threat & Containment** | Automated bot activity observed, checked against VirusTotal for reputation, and blocked. | **Fig 14, 15, 16** (Bot activity, VirusTotal output, malicious bot blocked) | Command and Control / Impact — Remediation & Blocking |

## Rule limitations

| Rule / Detection Area | Observed Limitation | Operational Impact | Recommended Mitigation |
| :--- | :--- | :--- | :--- |
| **Brute-Force Thresholding (Fig 4a–5)** | High volume of failed logons only alerts after threshold/frequency conditions are met; slow-and-low password spraying can slip under the radar. | Delayed detection of credential attacks until multiple failures occur. | Lower alert thresholds for privileged accounts and add long-window correlation rules. |
| **Valid Account / Logon Correlation (Fig 6a–8)** | Custom rules struggle to distinguish legitimate `intern` logins from compromised sessions without baseline behavioral context. | Increased false positives or missed lateral movement during business hours. | Enforce source-IP allowlisting, MFA, and impossible-travel / off-hours logon correlation. |
| **Privilege Escalation Detection (`Rule 100102`)** | Relies on specific event IDs (e.g., special privileges assigned to new logon), which trigger frequently for legitimate admin tasks. | Alert fatigue if routine administrative sessions aren't filtered out. | Baseline known admin accounts/hosts and suppress expected service-account noise. |
| **Command Execution (`Rule 100105`)** | Static keyword/command matching can be bypassed with obfuscation, encoding, or living-off-the-land binaries (LOLBins). | Blind spots against encoded PowerShell or renamed utilities. | Enable Sysmon command-line logging, script block logging, and behavioral detection. |
| **Log Clearing (Fig 13)** | Detection occurs *after* the logs are wiped, meaning earlier unshipped telemetry may be lost permanently. | Incomplete forensic timeline on the compromised endpoint. | Stream logs in real time to an external SIEM (Wazuh) with write-once/immutable retention. |
| **Bot / IOC Blocking (Fig 14–16)** | Reactive blocking based on VirusTotal lookups and static IPs doesn't stop attackers rotating through new IPs or proxies. | Temporary containment; attacker can re-engage from fresh infrastructure. | Pair IP blocking with rate limiting, WAF challenges, and automated threat-intel feeds. |
