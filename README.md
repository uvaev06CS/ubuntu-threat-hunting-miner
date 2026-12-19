# Linux Incident Response: Detecting, Neutralizing & Monitoring an Unauthorized Cryptominer

## Incident Overview
Abnormal CPU spikes and excessive cooling fan activity were reported on an Ubuntu logistics server (`fhm3q5sqegg8mcnjseum`) during minimal operational load. This case study documents the end-to-end Blue Team investigation, root cause analysis, containment, remediation, and deployment of an automated Bash monitoring script to prevent recurrence.

---

## Repository Structure
```text
linux-incident-response-cryptominer/
├── README.md
├── scripts/
│   └── miner_checker.sh
└── images/
    ├── 01-high-cpu-process.png
    ├── 02-cron-persistence.png
    ├── 03-auth-log-useradd.png
    ├── 04-remediation-verification.png
    └── 05-monitoring-log.png
```

---

## 1. Threat Detection & Root Cause Analysis

### System Information & Process Triage
Collected host and OS details into `host_info.txt`, then inspected running processes sorted by CPU utilization:
```bash
hostnamectl > host_info.txt && cat /etc/os-release >> host_info.txt
ps aux --sort=-%cpu | head -n 10
```
* **Malicious Process:** `/opt/system/miner` (simulated using the `stress` utility)
* **User Context:** `minerusr` (non-privileged account; not a member of the `sudo` group)
* **Execution Path:** Resolved via `/proc/<PID>/exe` pointing to `/opt/system/miner`

![High CPU Process](images/01-high-cpu-process.png)

### Directory Permissions Audit
Inspecting the parent directory revealed overly permissive access rights:
```bash
ls -ld /opt/system
```
* **Finding:** `/opt/system` had `777` (`drwxrwxrwx`) permissions, allowing any unprivileged user to write and execute arbitrary binaries in a system directory normally restricted to `root`.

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

![Cron Persistence](images/02-cron-persistence.png)

### Account Creation Forensics
Audited `/var/log/auth.log` to establish the timeline of compromise:
```bash
sudo grep -E "useradd|adduser" /var/log/auth.log
```
* **Finding:** Rogue user `minerusr` (`UID=1005`, `GID=1006`, home `/home/minerusr`) was created on `2026-12-08T19:42:03+00:00`.

![Auth Log User Creation](images/03-auth-log-useradd.png)

---

## 2. Containment & Remediation

1. **Removed Cron Persistence:**
   ```bash
   crontab -r
   crontab -l
   # Output: no crontab for ubuntu
   ```

2. **Terminated Active Malicious Processes:**
   ```bash
   sudo pkill -9 -u minerusr
   ps aux --sort=-%cpu | head -n 10
   ```

3. **Deleted Rogue User Account:**
   ```bash
   sudo userdel -r minerusr
   getent passwd minerusr
   # Output: empty (account removed)
   ```

4. **Removed Malicious Binary & Hardened Directory Permissions:**
   ```bash
   sudo rm -f /opt/system/miner
   ls -la /opt/system

   sudo chown root:root /opt/system
   sudo chmod 755 /opt/system
   ls -ld /opt/system
   # Output: drwxr-xr-x 2 root root 4096 /opt/system
   ```

![Remediation Verification](images/04-remediation-verification.png)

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
```cron
* * * * * /home/ubuntu/miner_checker.sh
```

### Verification & Testing
1. **Cryptominer Simulation:** Re-executed `create.sh` and confirmed `/var/log/checker/miner_checker.log` logged both the `miner` process detection and its `100%` CPU usage.
2. **CPU Spike Test:** Ran `stress --cpu 1 --timeout 90s` and confirmed the script captured the `stress` process exceeding the 50% CPU threshold.

![Monitoring Log](images/05-monitoring-log.png)

---

## Key Takeaways
* **Check all cron contexts:** Persistence was hidden inside the primary user's crontab (`/var/spool/cron/crontabs/ubuntu`) rather than the rogue user's own crontab.
* **Fix root causes, not just symptoms:** Killing child PIDs without removing persistence or hardening `/opt/system` (`777` → `755`) leaves the host vulnerable to immediate reinfection.
* **Automate continuous detection:** Lightweight Bash + `cron` scripts provide immediate alerting for unauthorized workloads and CPU anomalies on headless Linux servers.
