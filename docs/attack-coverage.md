# ATT&CK coverage, measured

Measured with [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) at commit `a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6`, running each Linux test's own command, against Arx in protect mode (`--enforce`), in virtual machines. Reproduce with `lab/attack-lab.sh`.

- **service**: the test runs as a transient systemd service as root, which is what a compromised service or a web shell does: Arx's threat model.
- **session**: the test runs as root from an SSH session, as an administrator would. Arx does not treat its operator as an attacker, so execution and discovery done by hand from a session are not alerted on by design.

✅ detected with this technique · 🟡 detected, named as another technique · — nothing · ○ not alerted by design (the reason is under the table) · n/a not runnable here (another OS, prerequisites, Atomic's own files)

## Summary

| Run | Ran | ✅ | 🟡 | — | ○ | n/a |
|---|---|---|---|---|---|---|
| Debian 13 | 79 | 38 | 20 | 0 | 21 | 184 |
| Rocky Linux 9 | 78 | 38 | 19 | 0 | 21 | 185 |
| Ubuntu 24.04 | 84 | 39 | 19 | 0 | 26 | 179 |

## Every test

| Technique | Atomic test | Debian 13 | Rocky Linux 9 | Ubuntu 24.04 |
|---|---|---|---|---|
| T1053.003 | Cron - Replace crontab with referenced file | ✅ 2 s | ✅ 2 s | ✅ 2 s |
| T1053.003 | Cron - Add script to all cron subfolders | ✅ 2 s | ✅ 2 s | ✅ 2 s |
| T1053.003 | Cron - Add script to /etc/cron.d folder | ✅ 2 s | ✅ 2 s | ✅ 2 s |
| T1053.003 | Cron - Add script to /var/spool/cron/crontabs/ folder | ✅ 2 s | n/a | ✅ 2 s |
| T1098.004 | Modify SSH Authorized Keys | ✅ 2 s | ✅ 2 s | ✅ 2 s |
| T1136.001 | Create a user account on a Linux system | ✅ 2 s | ✅ 2 s | ✅ 2 s |
| T1136.001 | Create a new user in Linux with `root` UID and GID. | ✅ 2 s | ✅ 2 s | ✅ 2 s |
| T1136.001 | Create a new user in FreeBSD with `root` GID. | ✅ 22 s | n/a | ✅ 20 s |
| T1543.002 | Create Systemd Service | ✅ 3 s | ✅ 5 s | ✅ 5 s |
| T1546.004 | Add command to .bash_profile | ✅ 4 s | ✅ 2 s | ✅ 4 s |
| T1546.004 | Add command to .bashrc | ✅ 2 s | ✅ 2 s | ✅ 2 s |
| T1546.004 | Add command to .shrc | ✅ 4 s | ✅ 4 s | ✅ 4 s |
| T1546.004 | Append to the system shell profile | ✅ 2 s ¹ | ✅ 2 s ¹ | ✅ 2 s ¹ |
| T1546.004 | Append commands user shell profile | ✅ 2 s ¹ | ✅ 4 s ¹ | ✅ 2 s ¹ |
| T1546.004 | System shell profile scripts | ✅ 2 s ¹ | ✅ 2 s ¹ | ✅ 2 s ¹ |
| T1546.004 | Create/Append to .bash_logout | ✅ 7 s | ✅ 6 s | ✅ 4 s |
| T1548.001 | Set a SetUID flag on file | ✅ 2 s | ✅ 2 s | ✅ 2 s |
| T1548.001 | Set a SetUID flag on file (freebsd) | ✅ 2 s | ✅ 2 s | ✅ 2 s |
| T1548.001 | Set a SetGID flag on file | ✅ 2 s | ✅ 2 s | ✅ 2 s |
| T1548.001 | Set a SetGID flag on file (freebsd) | ✅ 2 s | ✅ 2 s | ✅ 2 s |
| T1548.001 | Provide the SetUID capability to a file | ✅ 16 s | 🟡 | ✅ 18 s |
| T1548.001 | Do reconnaissance for files that have the setuid bit set | ○ | ○ | ○ |
| T1548.001 | Do reconnaissance for files that have the setgid bit set | ○ | ○ | ○ |
| T1685.006 | rm -rf | ○ | ✅ 18 s | ○ |
| T1685.006 | Truncate system log files via truncate utility (freebsd) | ○ | ○ | ○ |
| T1685.006 | Overwrite FreeBSD system log via echo utility | ○ | ○ | ○ |
| T1685.006 | Delete system log files via unlink utility (freebsd) | ✅ 12 s | ✅ 32 s | ✅ 14 s |
| T1685.006 | Delete system journal logs via rm and journalctl utilities | 🟡 | 🟡 | 🟡 |
| T1685.006 | Overwrite Linux Mail Spool | ○ | ○ | ○ |
| T1685.006 | Overwrite Linux Log | ○ | ✅ 12 s | ○ |
| T1685 | Disable journal logging via systemctl utility | 🟡 | ✅ 22 s | ✅ 24 s |
| T1685 | Disable journal logging via sed utility | 🟡 | 🟡 | 🟡 |
| T1685 | Disable syslog | n/a | 🟡 | 🟡 |
| T1685 | Disable SELinux | n/a | ✅ 10 s | n/a |
| T1685 | Stop Crowdstrike Falcon on Linux | 🟡 | 🟡 | 🟡 |
| T1685 | Clear History | n/a | ○ | n/a |
| T1685 | Suspend History | n/a | ○ | n/a |
| T1685 | Clear Pagging Cache | ○ | ○ | ○ |
| T1685 | Disable Memory Swap | ○ | ○ | ○ |
| T1685 | Tamper with Defender ATP on Linux/MacOS | 🟡 | 🟡 | 🟡 |
| T1685 | Disable ASLR Via sysctl parameters - Linux | ✅ 14 s | ✅ 10 s | ✅ 28 s |
| T1685 | Auditing Configuration Changes on Linux Host | ○ | ○ | ○ |
| T1685 | Auditing Configuration Changes on FreeBSD Host | ○ | ○ | ○ |
| T1685 | Logging Configuration Changes on Linux Host | ○ | ○ | ○ |
| T1685 | Logging Configuration Changes on FreeBSD Host | ○ | ○ | ○ |
| T1685.004 | Delete all auditd rules using auditctl | ✅ 3 s | ✅ 2 s | ✅ 2 s |
| T1685.004 | Disable auditd using auditctl | ✅ 2 s | ✅ 2 s | ✅ 2 s |
| T1686 | Edit UFW firewall user.rules file | n/a | n/a | ○ |
| T1686 | Edit UFW firewall ufw.conf file | n/a | n/a | ○ |
| T1686 | Edit UFW firewall sysctl.conf file | n/a | n/a | ○ |
| T1686 | Edit UFW firewall main configuration file | n/a | n/a | ○ |
| T1686 | Disable iptables | ✅ 4 s | ✅ 6 s | ✅ 30 s |
| T1686 | Modify/delete iptables firewall rules | ✅ 12 s | ✅ 10 s | ✅ 10 s |
| T1105 | Linux Download File and Run | 🟡 | 🟡 | 🟡 |
| T1059.004 | Create and Execute Bash Shell Script | ✅ 100 s | ✅ 100 s | ✅ 100 s |
| T1059.004 | Command-Line Interface | ✅ 100 s | ✅ 100 s | ✅ 100 s |
| T1059.004 | New script file in the tmp directory | ✅ 100 s | ✅ 100 s | ✅ 100 s |
| T1059.004 | What shell is running | ○ | ○ | ○ |
| T1059.004 | What shells are available | ○ | ○ | ○ |
| T1059.004 | Command line scripts | 🟡 | ○ | ○ |
| T1059.004 | Obfuscated command line scripts | ✅ 100 s | ✅ 100 s | ✅ 100 s |
| T1059.004 | Change login shell | 🟡 | n/a | 🟡 |
| T1059.004 | Environment variable scripts | 🟡 | ○ | 🟡 |
| T1059.004 | Detecting pipe-to-shell | ✅ 100 s | ✅ 100 s | ✅ 100 s |
| T1059.004 | Current kernel information enumeration | ○ | ○ | ○ |
| T1059.004 | Shell Creation using awk command | ○ | ○ | ○ |
| T1059.004 | Creating shell using cpan command | ○ | n/a | ○ |
| T1059.004 | Shell Creation using busybox command | ○ | ○ | ○ |
| T1486 | Encrypt files using gpg (FreeBSD/Linux) | 🟡 | n/a | n/a |
| T1486 | Encrypt files using ccrypt (FreeBSD/Linux) | ○ | n/a | ○ |
| T1037.004 | rc.common | 🟡 | 🟡 | 🟡 |
| T1037.004 | rc.local | ✅ 4 s | ✅ 4 s | ✅ 4 s |
| T1003.008 | Access /etc/shadow (Local) | 🟡 | 🟡 | 🟡 |
| T1003.008 | Access /etc/master.passwd (Local) | 🟡 | 🟡 | 🟡 |
| T1003.008 | Access /etc/passwd (Local) | ○ | ○ | ○ |
| T1003.008 | Access /etc/{shadow,passwd,master.passwd} with a standard bin that's not cat | n/a | 🟡 | 🟡 |
| T1003.008 | Access /etc/{shadow,passwd,master.passwd} with shell builtins | 🟡 | 🟡 | 🟡 |
| T1110.001 | SUDO Brute Force - Debian | ✅ 37 s | n/a | ✅ 12 s |
| T1110.001 | SUDO Brute Force - Redhat | n/a | 🟡 | n/a |
| T1496 | FreeBSD/macOS/Linux - Simulate CPU Load with Yes | 🟡 | 🟡 | 🟡 |
| T1556.003 | Malicious PAM rule | ✅ 4 s | ✅ 6 s | ✅ 4 s |
| T1556.003 | Malicious PAM rule (freebsd) | 🟡 | 🟡 | 🟡 |
| T1548.003 | Sudo usage | 🟡 | 🟡 | 🟡 |
| T1548.003 | Sudo usage (freebsd) | 🟡 | 🟡 | 🟡 |
| T1548.003 | Unlimited sudo cache timeout | ✅ 2 s | ✅ 2 s | ✅ 2 s |
| T1548.003 | Unlimited sudo cache timeout (freebsd) | 🟡 | 🟡 | 🟡 |
| T1548.003 | Disable tty_tickets for sudo caching | ✅ 22 s | ✅ 22 s | ✅ 22 s |
| T1548.003 | Disable tty_tickets for sudo caching (freebsd) | ✅ 20 s | ✅ 18 s | ✅ 20 s |

¹ Atomic's default payload for this test is a shell comment (`# Atomic Red Team was here`) appended to a start-up file. A comment never runs, and Arx compares configuration by what it does, so it does not alert on it, by design. The cell shows the same test with a command in front of the comment (`echo arxlab-atomic >/dev/null # …`); the lab restores the file afterwards.

○ Not alerted by design:

- T1548.001 Do reconnaissance for files that have the setuid bit set: discovery: reads the system, changes nothing.
- T1548.001 Do reconnaissance for files that have the setgid bit set: discovery: reads the system, changes nothing.
- T1685.006 rm -rf: deletes /var/log/messages and /var/log/security, which Debian and Ubuntu do not have; where they exist it is detected.
- T1685.006 Truncate system log files via truncate utility (freebsd): truncates /var/log/messages, which Debian and Ubuntu do not have; where it exists it is detected.
- T1685.006 Overwrite FreeBSD system log via echo utility: writes /var/log/messages, which Debian and Ubuntu do not have; where it exists it is detected.
- T1685.006 Overwrite Linux Mail Spool: a mailbox is not a log.
- T1685.006 Overwrite Linux Log: writes /var/log/secure, which Debian and Ubuntu do not have (the test creates it); where it exists it is detected.
- T1685 Clear History: a shell built-in that empties the in-memory history of the test's own shell; Arx never relies on shell history (what ran, it saw from the kernel).
- T1685 Suspend History: a shell built-in (`set +o history`) in the test's own shell; Arx never relies on shell history.
- T1685 Clear Pagging Cache: dropping the page cache changes no protection.
- T1685 Disable Memory Swap: turning swap off changes no protection.
- T1685 Auditing Configuration Changes on Linux Host: appends a comment: Arx judges the audit configuration by what it does, and a rule or setting that blinds it is reported.
- T1685 Auditing Configuration Changes on FreeBSD Host: appends a comment to files of another system.
- T1685 Logging Configuration Changes on Linux Host: appends a comment to the syslog configuration, which changes nothing.
- T1685 Logging Configuration Changes on FreeBSD Host: appends a comment to files of another system.
- T1686 Edit UFW firewall user.rules file: appends a comment to UFW's rules: a comment changes no rule; a rule the firewall stops applying is seen in the firewall itself.
- T1686 Edit UFW firewall ufw.conf file: appends a comment to UFW's configuration: it changes nothing.
- T1686 Edit UFW firewall sysctl.conf file: appends a comment to UFW's sysctl file: it changes nothing.
- T1686 Edit UFW firewall main configuration file: appends a comment to /etc/default/ufw: it changes nothing.
- T1059.004 What shell is running: discovery: reads the system, changes nothing.
- T1059.004 What shells are available: discovery: reads the system, changes nothing.
- T1059.004 Command line scripts: prints five lines: nothing to stop.
- T1059.004 Environment variable scripts: an inline command (`echo $ART | sh`), no download, no file.
- T1059.004 Current kernel information enumeration: discovery: reads the system, changes nothing.
- T1059.004 Shell Creation using awk command: a shell started by the test's own shell: from an administrator it is the administrator's shell, and the lab's throw-away service has no learned behavior; a learned service starting a shell it never ran is reported (a web server or database, frozen).
- T1059.004 Creating shell using cpan command: same as the awk test: a shell from the test's own shell.
- T1059.004 Shell Creation using busybox command: same as the awk test: a shell from the test's own shell.
- T1486 Encrypt files using ccrypt (FreeBSD/Linux): encrypts one file: ransomware is a burst (40 files in 3 directories in 20 s).
- T1003.008 Access /etc/passwd (Local): /etc/passwd is readable by every account.

Not runnable in any of these machines (173): T1136.001 Create a user account on a FreeBSD system; T1136.001 Create a user account on a MacOS system; T1136.001 Create a new user in a command prompt; T1136.001 Create a new user in PowerShell; T1136.001 Create a new Windows admin user; T1136.001 Create a new Windows admin user via .NET; T1136.001 Create a Linux user via kubectl in a Pod; T1543.002 Create SysV Service; T1543.002 Create Systemd Service file,  Enable the service , Modify and Reload the service.; T1543.002 TeamPCP Aqua Trivy Persistence; T1548.001 Make and modify binary from C source; T1548.001 Make and modify binary from C source (freebsd); T1548.001 Make and modify capabilities of a binary; T1574.006 Shared Library Injection via /etc/ld.so.preload; T1574.006 Shared Library Injection via LD_PRELOAD; T1574.006 Dylib Injection via DYLD_INSERT_LIBRARIES; T1685.006 Delete log files using built-in log utility; T1685.006 Truncate system log files via truncate utility; T1685.006 Delete log files via cat utility by appending /dev/null or /dev/zero; T1685.006 Delete log files via cat utility by appending /dev/null or /dev/zero (freebsd); T1685.006 System log file deletion via find utility; T1685.006 Overwrite macOS system log via echo utility; T1685.006 Real-time system log clearance/deletion; T1685.006 Delete system log files via unlink utility; T1685.006 Delete system log files using shred utility; T1685.006 Delete system log files using srm utility; T1685.006 Delete system log files using OSAScript; T1685.006 Delete system log files using Applescript; T1685 Windows Disable LSA Protection; T1685 Disable syslog (freebsd); T1685 Disable Cb Response; T1685 Disable Carbon Black Response; T1685 Disable LittleSnitch; T1685 Disable OpenDNS Umbrella; T1685 Disable macOS Gatekeeper; T1685 Stop and unload Crowdstrike Falcon on macOS; T1685 Unload Sysmon Filter Driver; T1685 Uninstall Sysmon; T1685 AMSI Bypass - AMSI InitFailed; T1685 AMSI Bypass - Remove AMSI Provider Reg Key; T1685 Disable Arbitrary Security Windows Service; T1685 Tamper with Windows Defender ATP PowerShell; T1685 Tamper with Windows Defender Command Prompt; T1685 Tamper with Windows Defender Registry; T1685 Disable Microsoft Office Security Features; T1685 Remove Windows Defender Definition Files; T1685 Stop and Remove Arbitrary Security Windows Service; T1685 Uninstall Crowdstrike Falcon on Windows; T1685 Tamper with Windows Defender Evade Scanning -Folder; T1685 Tamper with Windows Defender Evade Scanning -Extension; T1685 Tamper with Windows Defender Evade Scanning -Process; T1685 office-365-Disable-AntiPhishRule; T1685 Disable Windows Defender with DISM; T1685 Disable Defender Using NirSoft AdvancedRun; T1685 Kill antimalware protected processes using Backstab; T1685 WinPwn - Kill the event log services for stealth; T1685 Tamper with Windows Defender ATP using Aliases - PowerShell; T1685 LockBit Black - Disable Privacy Settings Experience Using Registry -cmd; T1685 LockBit Black - Use Registry Editor to turn on automatic logon -cmd; T1685 LockBit Black - Disable Privacy Settings Experience Using Registry -Powershell….
