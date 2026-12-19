Linux Incident Response: Detecting, Neutralizing, and Monitoring an Unauthorized Cryptominer
Incident Overview
During routine operations on a logistics server running Ubuntu Linux, administrators noticed abnormally high fan speeds and sustained CPU utilization despite minimal warehouse workload. This raised suspicion of unauthorized resource hijacking (cryptojacking).

This repository documents the end-to-end Incident Response (IR) process—from threat hunting and root cause analysis to containment, remediation, system hardening, and deploying an automated Bash monitoring solution.

Repository Structure
linux-incident-response-cryptominer/
├── README.md                  # Full incident response report
├── scripts/
│   └── miner_checker.sh       # Automated Bash script for process & CPU monitoring
└── images/                    # Terminal screenshots documenting each IR phase
    ├── 01-high-cpu-process.png
    ├── 02-cron-persistence.png
    ├── 03-auth-log-useradd.png
    ├── 04-remediation-verification.png
    └── 05-monitoring-log.png
Phase 1: Detection & Root Cause Analysis
1. Host & OS Identification
Baseline system information (hostname, kernel version, and OS release) was collected and saved to host_info.txt:

hostnamectl > host_info.txt && cat /etc/os-release >> host_info.txt
2. High-CPU Process Discovery
Using ps aux --sort=-%cpu (and interactive top), an anomalous process consuming nearly 100% CPU was identified.

Executable path: /opt/system/miner (confirmed via ls -la /proc/<PID>/exe)
Execution context: Unauthorized user account minerusr
Privileges: Non-privileged account (confirmed via groups minerusr and sudo -l -U minerusr; not a member of the sudo group).
High CPU Process

3. Insecure Directory Permissions
Inspecting the directory containing the malicious binary revealed critically weak permissions:

ls -ld /opt/system
# drwxrwxrwx 2 root root 4096 ... /opt/system
Because /opt/system had world-writable permissions (777 / drwxrwxrwx), any unprivileged user could drop and execute malicious files inside a system directory normally restricted to root.

4. Persistence Mechanism (cron)
Terminating the process directly via kill -9 <PID> only stopped the workload temporarily—it re-spawned within minutes with a new PID. Auditing the system schedulers revealed the persistence entry in /var/spool/cron/crontabs/ubuntu:

*/1 * * * * exec sudo -u minerusr /opt/system/miner --cpu 1 --timeout 58s
Trigger frequency: Every minute (*/1 * * * *).
Runtime behavior: The binary ran for 58s and exited 2 seconds before the next cron invocation to avoid spawning multiple overlapping instances that would immediately crash the host.
Cron Persistence

5. Forensic Timeline (/var/log/auth.log)
Filtering authentication logs pinpointed the exact moment the rogue account was created:

sudo grep -E "useradd|adduser" /var/log/auth.log
Timestamp: 2026-12-08T19:42:03 — useradd created group minerusr (GID 1006) and user minerusr (UID 1005, home /home/minerusr, shell /bin/bash).
Auth Log Analysis

Phase 2: Containment, Eradication & Hardening
To permanently neutralize the threat without allowing it to respawn:

Disabled Persistence: Removed the malicious cron schedule (crontab -r) and verified it was empty (crontab -l $\rightarrow$ no crontab for ubuntu).
Terminated Active Processes: Killed all processes owned by the rogue user simultaneously:
sudo pkill -9 -u minerusr
Removed Rogue Account: Deleted the user and its home directory, then confirmed removal via getent passwd:
sudo userdel -r minerusr
getent passwd minerusr
Deleted Malicious Artifact & Hardened Permissions: Removed /opt/system/miner and restored secure root:root ownership with 755 (drwxr-xr-x) permissions:
sudo rm -f /opt/system/miner
sudo chown root:root /opt/system
sudo chmod 755 /opt/system
ls -ld /opt/system
Remediation Verification

Phase 3: Proactive Monitoring & Automation
To detect any recurrence of the miner or similar CPU-intensive anomalies, an automated Bash monitoring solution was deployed:

Secured Log Directory: Created /var/log/checker/ owned by the monitoring user with strict 700 (drwx------) permissions so no other users can read or tamper with logs.
Detection Script (scripts/miner_checker.sh): Runs via crontab every minute (* * * * * /home/ubuntu/miner_checker.sh). It performs two checks:
Searches for any running process named miner and logs its status with a timestamp.
Identifies any process consuming more than 50% CPU using ps and awk.
Validation Testing:
Re-ran the incident simulation script (create.sh) $\rightarrow$ confirmed alert ВНИМАНИЕ! Обнаружен майнер miner! and 100% CPU alert in /var/log/checker/miner_checker.log.
Ran stress --cpu 1 --timeout 90s $\rightarrow$ confirmed the script detected and logged the stress process exceeding the 50% CPU threshold.
Monitoring Log

Key Takeaways & Mitigations
Least Privilege: Never leave system directories like /opt/system world-writable (777); enforce 755 owned by root:root.
Defense in Depth: Regularly audit user and system crontab entries, monitor /var/log/auth.log for unexpected account creation, and automate CPU anomaly detection.
