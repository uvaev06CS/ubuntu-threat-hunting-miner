# Linux Incident Response: Detecting, Neutralizing & Monitoring an Unauthorized Cryptominer

## Incident Overview
Abnormal CPU spikes and excessive cooling fan activity were reported on an Ubuntu server (`fhm3q5sqegg8mcnjseum`) during minimal operational load. This case study documents the end-to-end Blue Team investigation, root cause analysis, containment, remediation, and deployment of an automated Bash monitoring script to prevent recurrence.

---

## Repository Structure
```text
linux-incident-response-cryptominer/
├── README.md
├── scripts/
│   └── miner_checker.sh
└── images/
    ├── 01-high-cpu-process.png
    ├── 02-file-permissions.png
    ├── 03-cron-persistence.png
    ├── 04-auth-log-useradd.png
    ├── 05-cron-removed.png
    ├── 06-user-deleted.png
    ├── 07-getent-check.png
    ├── 08-processes-clean.png
    ├── 09-checker-dir-perms.png
    ├── 10-monitoring-cron.png
    └── 11-monitoring-log.png
```

---

## 1. Threat Detection & Root Cause Analysis

### System Information & Process Triage
Collected host and OS details, then inspected running processes sorted by CPU utilization:
```bash
hostnamectl > host_info.txt && cat /etc/os-release >> host_info.txt
ps aux --sort=-%cpu | head -n 10
```
* **Malicious Process:** `/opt/system/miner` (simulated using the `stress` utility)
* **User Context:** `minerusr` (non-privileged account; PID `2637`, `99.9%` CPU)
* **Execution Path:** `/opt/system/miner --cpu 1 --timeout 58s`

![High CPU Process](images/01-high-cpu-process.png)

### File & Directory Permissions Audit
Inspecting the binary and its parent directory revealed overly permissive access rights:
```bash
ls -ld /opt/system/miner
```
* **Finding:** `/opt/system/miner` (and `/opt/system`) had `777` (`rwxrwxrwx`) permissions, allowing any unprivileged user to write and execute arbitrary binaries in a system directory normally restricted to `root`.

![Insecure Permissions](images/02-file-permissions.png)

### Persistence Mechanism (`cron`)
Terminating the process directly via `kill -9 <PID>` only provided temporary relief—the workload returned within a minute with a new PID. Searching system and user cron directories revealed the persistence entry:
```bash
sudo grep -rnE "minerusr|miner" /etc/crontab /etc/cron.* /var/spool/cron/
```
* **Location:** `/var/spool/cron/crontabs/ubuntu` (line 5)
* **Cron Entry:**
  ```cron
  */1 * * * * exec sudo -u minerusr /opt/system/miner --cpu 1 --timeout 58s
  ```
* **Behavior:** Executed every minute as `minerusr` via `sudo` from the `ubuntu` user's crontab. The `--timeout 58s` flag deliberately terminated each instance 2 seconds before the next cron cycle to avoid spawning overlapping processes that could crash the host immediately.

![Cron Persistence](images/03-cron-persistence.png)

### Account Creation Forensics
Audited `/var/log/auth.log` to establish the timeline of compromise:
```bash
sudo grep -E "useradd|adduser" /var/log/auth.log
```
* **Finding:** Rogue user `minerusr` (`UID=1005`, `GID=1006`, home `/home/minerusr`) was created on `2026-12-08T19:42:03+00:00`.

![Auth Log User Creation](images/04-auth-log-useradd.png)

---

## 2. Containment & Remediation

1. **Removed Cron Persistence:**
   ```bash
   crontab -r && crontab -l
   # Output: no crontab for ubuntu
   ```

   ![Cron Removed](images/05-cron-removed.png)

2. **Terminated Active Malicious Processes & Deleted Rogue User Account:**
   ```bash
   sudo pkill -9 -u minerusr
   sudo userdel -r minerusr
   ```

   ![User Deleted](images/06-user-deleted.png)

3. **Verified Account Removal:**
   ```bash
   getent passwd | tail -n 5
   getent passwd minerusr
   # Output: empty (account removed)
   ```

   ![Getent Verification](images/07-getent-check.png)

4. **Confirmed Clean Process List:**
   ```bash
   ps aux --sort=-%cpu | head -n 10
   ```

   ![Clean Process List](images/08-processes-clean.png)

5. **Removed Malicious Binary & Hardened Directory Permissions:**
   ```bash
   sudo rm -f /opt/system/miner
   ls -la /opt/system

   sudo chown root:root /opt/system
   sudo chmod 755 /opt/system
   ls -ld /opt/system
   # Output: drwxr-xr-x 2 root root 4096 /opt/system
   ```

---

## 3. Proactive Monitoring & Automation

### Secure Log Directory Setup
Created a dedicated logging directory restricted exclusively to the current user (`ubuntu`):
```bash
sudo mkdir -p /var/log/checker
sudo chown $USER:$USER /var/log/checker
sudo chmod 700 /var/log/checker
ls -ld /var/log/checker/
# Output: drwx------ 2 ubuntu ubuntu 4096 /var/log/checker/
```

![Checker Directory Permissions](images/09-checker-dir-perms.png)

### Detection Script (`scripts/miner_checker.sh`)
Implemented a Bash monitoring script that runs every minute to detect both the known `miner` process name and any process exceeding 50% CPU usage:
```bash
#!/bin/bash
export LC_ALL=C

LOG_FILE="/var/log/checker/miner_checker.log"
TIMESTAMP=$(date "+%Y-%m-%d %H:%M:%S")

# 1. Check for process named "miner"
MINER_PROC=$(ps -eo comm | grep -w "miner" | head -n 1)

if [ -n "$MINER_PROC" ]; then
    echo "[$TIMESTAMP] ВНИМАНИЕ! Обнаружен майнер $MINER_PROC!" >> "$LOG_FILE"
else
    echo "[$TIMESTAMP] майнер не обнаружен" >> "$LOG_FILE"
fi

# 2. Check for any process consuming > 50% CPU
ps -eo comm,%cpu --no-headers | awk '$2 > 50.0 {print $1, $2}' | while read proc cpu; do
    echo "[$TIMESTAMP] ВНИМАНИЕ! Процесс $proc потребляет CPU: ${cpu}%" >> "$LOG_FILE"
done
```

### Cron Scheduling
```bash
(crontab -l 2>/dev/null; echo "* * * * * /home/$USER/miner_checker.sh") | crontab -
crontab -l
```

![Monitoring Cron Job](images/10-monitoring-cron.png)

### Verification & Testing
Tested the monitoring script by re-running the incident simulation and verifying log entries in `/var/log/checker/miner_checker.log` (followed by a `stress --cpu 1 --timeout 90s` CPU spike test):

> **Note:** Log alert messages in the original lab screenshots are in Russian (`"майнер не обнаружен"` = *miner not detected*; `"ВНИМАНИЕ! Процесс miner потребляет CPU: 100%"` = *WARNING! Process miner is consuming CPU: 100%*).

![Monitoring Log](images/11-monitoring-log.png)

---

## Key Takeaways
* **Check all cron contexts:** Persistence was hidden inside the primary user's crontab (`/var/spool/cron/crontabs/ubuntu`) rather than the rogue user's own crontab.
* **Fix root causes, not just symptoms:** Killing child PIDs without removing persistence or hardening `/opt/system` (`777` → `755`) leaves the host vulnerable to immediate reinfection.
* **Automate continuous detection:** Lightweight Bash + `cron` scripts provide immediate alerting for unauthorized workloads and CPU anomalies on headless Linux servers.
