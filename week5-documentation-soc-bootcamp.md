# Capstone project documentation; SOC bootcamp with CCF

For the final week, the objectives are:

1. Deploy an IDS (Suricata or Snort)
2. Integrate it with the SIEM
3. Create a test case or scenario that your IDS can capture and forward to the SIEM.
4. Investigate the ingested scenario logs from the IDS.

The team decided we’ll be deploying Suricata, as a network-based IDS. This is because the Wazuh server already has an HIDS.

And the scenario we’ll be working with is: An employee who wanted to install software (Wazuh) on the system downloaded an installation script from an unofficial site (GitHub). The script sends out a reverse shell to the attacker’s machine. The attacker then enumerates and finds a root-owned executable with owner SUID permission, pulls the strings and finds that the binary relies on another Linux command, calling that command using the relative path. The attacker then exploits path hijacking to gain a root shell on the system.

For my architecture, I only have two devices:

![Fig 1: Network architecture diagram](https://miro.medium.com/v2/resize:fit:1400/1*ob55SUxLLGdHsoL2Wb_2tA.png)
*Fig 1: Network architecture diagram*

This, of course, breaks the principle that the host you monitor from must be different from the one you deploy your tools on. Just had to settle for this due to a shortage of resources.

Having installed `auditd`, Suricata, and Wazuh, now I need to create rules that detect the activities.

1. Script download from unofficial site: `auditd` + Suricata
2. Reverse shell: Suricata NIDS will detect that
3. Failed attempts to files and directories (lots of them is often a sign of commands like `find` being executed): `auditd` detects that
4. Downloads over HTTP: Suricata detects that
5. File creation and execution from `/tmp`: `auditd` monitors that
6. Mass file modification: `auditd`

I then decided to map the entire scenario out using the MITRE ATT&CK Navigator.

![Fig 2: Mitre attack mapping](https://miro.medium.com/v2/resize:fit:1400/1*BxH71ntSd0_5t4fnDXsIJA.jpeg)
*Fig 2: Mitre attack mapping*

Here’s a table containing just the selected techniques in the mapping and why:

![Fig 3: Mitre attack mapping](https://miro.medium.com/v2/resize:fit:1400/1*9PZ5DdsL4cw37ugB2lSMrQ.png)
*Fig 3: Mitre attack mapping*

Now, it’s time to engineer detection rules. First, Suricata:

```text
# Interactive Bash Reverse Shell Patterns
alert tcp $HOME_NET any -> $EXTERNAL_NET any (msg:"Outbound Interactive Shell Prompt"; flow:established,to_server; pcre:"/[a-zA-Z0-9_-]+@[a-zA-Z0-9_-]+:.*[\$#]\s*$/"; sid:1000016; rev:2;)

alert tcp $HOME_NET any -> $EXTERNAL_NET any (msg:"Outbound Reverse Shell id Command Output"; flow:established,to_server; content:"uid="; content:"gid="; distance:0; content:"groups="; distance:0; sid:1000020; rev:1;)

# CLI Tool HTTP Downloads (curl / wget)
alert http $HOME_NET any -> any any (msg:"CLI Tool HTTP Download Detected (wget/curl)"; flow:established,to_server; http.user_agent; pcre:"/^(Wget|curl)\//i"; sid:1000018; rev:1;)

alert http $HOME_NET any -> any any (msg:"HTTP Binary or Script Download Over Non-Standard/Direct IP"; flow:established,to_server; http.method; content:"GET"; http.uri; pcre:"/\.(py|sh|elf|bin)$/i"; sid:1000019; rev:1;)
```

Next, `auditd`:

```text
# 1. File creation or execution in /tmp
-w /tmp -p wx -k tmp_activity

# 2. Top-level /home directory modifications
-a always,exit -F arch=b64 -S rename,mkdir,creat,unlink,openat,unlinkat,renameat -F path=/home -F auid!=-1 -F key=home_top_activity

# 3. Failed file/directory access attempts (find / SUID enumeration)
-a always,exit -F arch=b64 -S openat -F exit=-EACCES -F auid>=1000 -F auid!=4294967295 -k file_enum_denied
-a always,exit -F arch=b64 -S openat -F exit=-EPERM -F auid>=1000 -F auid!=4294967295 -k file_enum_denied
```

And finally, Wazuh rules to bring everything together and raise alerts when necessary:

[ccf/capstone_detection rules.xml at main · pytha90ras/ccf](https://github.com/pytha90ras/ccf/blob/main/capstone_detection%20rules.xml)

Having simulated the entire activity, it’s time to investigate and reconstruct from the logs.

![Fig 4: All alerts](https://miro.medium.com/v2/resize:fit:2640/1*Knn1aLrWtlPgjHY9Jnl3rA.png)
*Fig 4: All alerts*

It all started at exactly Dec 24, 2026 @ 18:51:13.726. An alert was fired in Wazuh when Suricata detected the pattern specified in rule `1000016` in a packet.

![Fig 5a: Reverse shell](https://miro.medium.com/v2/resize:fit:1288/1*02HnUDOHxidty_RFISAe4w.png)
*Fig 5a: Reverse shell*

![Fig 5b: Reverse shell](https://miro.medium.com/v2/resize:fit:1240/1*_NR4dU0KB2y5HRNnSW2nHw.png)
*Fig 5b: Reverse shell*

A reverse shell was sent from `172.16.0.4:45666` to `196.220.136.124:4444`. A quick look at the IP address on VirusTotal shows that the IP address has never been flagged by any vendor, but that’s not enough to conclude the activity isn’t malicious.

![Fig 6: VirusTotal](https://miro.medium.com/v2/resize:fit:2000/1*-FFDYkaSwrrAAX7vfat-dA.png)
*Fig 6: VirusTotal*

The alert from Suricata also doesn’t give us any user account, user ID, or session ID.

At Dec 24, 2026 @ 18:52:11.735, an `auditd` alert fired stating there’s a surge in permission denied errors—this could be a sign of a command like `find` being executed on the system.

![Fig 7: Find command](https://miro.medium.com/v2/resize:fit:1244/1*DeGMlaAzuYnx7IEri4I7wQ.png)
*Fig 7: Find command*

And now, this gives us a username to work with (`sysadmin`).

At Dec 24, 2026 @ 18:55:50.684, a file named `cat` was downloaded via a command line tool (`wget`) over HTTP, from the same IP address the reverse shell was sent to (`196.220.136.124:8080`).

![Fig 8: cat download over HTTP](https://miro.medium.com/v2/resize:fit:1276/1*E07_ty5PSVxmlYegxsHFDg.png)
*Fig 8: cat download over HTTP*

We get an alert for file creation in `/tmp` immediately afterwards, and execution in `/tmp` came seconds after (Dec 24, 2026 @ 18:57:37.786). The file executed is `/tmp/cat`.

Analyzing the log for file execution, we see that the effective user ID (EUID) which executed the file is that of `root` (`0`). This could be achieved either by using `sudo`, or a SUID binary. The SUID binary is more plausible as this user has no `sudo` privilege, and the SUID idea is backed by the burst of permission denied errors earlier.

![Fig 9: File execution in /tmp](https://miro.medium.com/v2/resize:fit:1250/1*fRd1aW0dwvMBr49i6tDpGQ.png)
*Fig 9: File execution in /tmp*

The content of `/tmp/cat` couldn’t be recovered. However, at Dec 24, 2026 @ 18:58:11.788, we get two alerts: one for file creation in `/tmp`, another for download over HTTP.

![Fig 10a: CLI download over HTTP](https://miro.medium.com/v2/resize:fit:1264/1*tb_2NGT0YD7Qd_dlarX3nA.png)
*Fig 10a: CLI download over HTTP*

![Fig 10b: ransomware.py download](https://miro.medium.com/v2/resize:fit:1254/1*FpmIlTcah7zJdvY2f-K3PA.png)
*Fig 10b: ransomware.py download*

And from the file creation log, we can see that the EUID and SUID at creation is `root`. However, the audit user ID (AUID) was that of `sysadmin`. This session started as user `sysadmin`, which helps us track the activity even though they’ve now elevated privilege.

And at Dec 24, 2026 @ 18:58:21.790, we get an alert for program execution in `/tmp` by `python3`. The execution has process ID `3805`.

![Fig 11a: Execution in /tmp by python3](https://miro.medium.com/v2/resize:fit:1314/1*a_mCz6Z2x1ZEdyEx9iqjKw.png)
*Fig 11a: Execution in /tmp by python3*

And 4 milliseconds later (Dec 24, 2026 @ 18:58:21.794), we get an alert for mass file modification across users’ home directories by a single user.

![Fig 11b: Mass file modification](https://miro.medium.com/v2/resize:fit:1268/1*oTBZaEVxJj0JZTD0Qh0aaw.png)
*Fig 11b: Mass file modification*

And again, we can see that the original user here is `1001` (`sysadmin`), the compromised account. The modification was done by the executed program.

And at Dec 24, 2026 @ 18:58:21.791, a file (`README.md`) was dropped in `/home` by `python3.12`.

![Fig 12: Top directory modification](https://miro.medium.com/v2/resize:fit:1270/1*WJnx7bEYAZcA3EqsYxKRzA.png)
*Fig 12: Top directory modification*

## Timeline reconstruction

| Timestamp (Dec 24, 2026) | Source | Event / Activity | Key Indicators / Details |
| :--- | :--- | :--- | :--- |
| **18:51:13.726** | Suricata (Rule `1000016`) | Outbound interactive reverse shell detected | `172.16.0.4:45666` -> `196.220.136.124:4444` (IP unflagged on VirusTotal; no user/session ID captured) |
| **18:52:11.735** | `auditd` | Surge in permission-denied errors (`EACCES`/`EPERM`) | Likely SUID/file enumeration (`find`); tied to user `sysadmin` |
| **18:55:50.684** | Suricata | HTTP download of `cat` via `wget` | Downloaded from `196.220.136.124:8080` (same IP as the reverse shell) |
| **18:57:37.786** | `auditd` | File creation and execution in `/tmp` | `/tmp/cat` executed with EUID `0` (`root`), indicating likely SUID privilege escalation |
| **18:58:11.788** | Suricata + `auditd` | HTTP download and creation of `ransomware.py` in `/tmp` | EUID/SUID at creation: `root`; AUID: `sysadmin` (confirming original compromised session) |
| **18:58:21.790** | `auditd` | Execution of script in `/tmp` by `python3` | Process ID (PID) `3805` |
| **18:58:21.791** | `auditd` | Top-level `/home` directory modification | `README.md` dropped in `/home` by `python3.12` |
| **18:58:21.794** | `auditd` | Mass file modification across `/home` directories | Originating AUID: `1001` (`sysadmin`) |

## Limitations

1. The reverse shell detected by Suricata NIDS couldn’t be chained to the activities detected by `auditd`. The only piece connecting them is the destination IP address, which isn’t enough to establish a direct relation.
2. The specific program with the SUID bit (`/opt/accounting`) was never detected at any point in the log.
