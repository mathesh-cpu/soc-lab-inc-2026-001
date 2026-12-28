# INC-2026-001: Linux SSH Brute-Force Triage & Endpoint Hardening

**Role:** Tier-1 SOC Analyst / Linux Systems Administrator  
**Environment:** Ubuntu Linux (`soc-ubuntu-target` / `ip-172-31-37-120`), Wazuh Manager & Agent, OpenSSH, UFW, `fail2ban`  
**MITRE ATT&CK:** `T1110` (Brute Force), `T1078` (Valid Accounts)  
**Verdict:** True Positive — Automated SSH Credential Stuffing / Brute-Force Attempt (Contained)

---

## 1. Executive Summary

Following a high-frequency spike in authentication failure alerts on the Wazuh dashboard, `/var/log/auth.log` was triaged on host `soc-ubuntu-target` (`ip-172-31-37-120`). Investigation confirmed **11 failed SSH login attempts** (22 `Invalid user` and `Failed password` events) occurring within a 38-second window (`2026-12-22T16:20:11Z` to `2026-12-22T16:20:49Z`) targeting non-existent administrative and service accounts (`admin`, `oracle`, `deploy`, `testuser`).

Cross-checking successful authentication records confirmed legitimate administrative sessions occurred strictly via SSH public-key authentication (`Accepted publickey`), with zero unauthorized password logins. Post-triage hardening enforced key-only SSH authentication, automated IP banning via `fail2ban`, UFW ingress filtering, and Wazuh File Integrity Monitoring (FIM).

---

## 2. Investigation & Triage Findings

| Timestamp (UTC) | Targeted Username | Failed Attempts | Event Pattern |
| :--- | :--- | :--- | :--- |
| `2026-12-22 16:20:11 – 16:20:16` | `admin` | 2 | `Invalid user` + `Failed password` (`ssh2`) |
| `2026-12-22 16:20:18 – 16:20:27` | `oracle` | 3 | `Invalid user` + `Failed password` (`ssh2`) |
| `2026-12-22 16:20:29 – 16:20:38` | `deploy` | 3 | `Invalid user` + `Failed password` (`ssh2`) |
| `2026-12-22 16:20:40 – 16:20:49` | `testuser` | 3 | `Invalid user` + `Failed password` (`ssh2`) |

### Visual Evidence
* **Wazuh Authentication Failure Spike:**  
  ![Wazuh SSH Brute Force Dashboard](screenshots/01-wazuh-ssh-bruteforce-dashboard.png)
* **`/var/log/auth.log` Triage Output:**  
  ![Auth Log Triage Entries](screenshots/02-auth-log-triage-entries.png)
* **Endpoint Hardening & Wazuh FIM Verification:**  
  ![System Hardening and FIM](screenshots/03-system-hardening-and-fim.png)

---

## 3. Containment & Endpoint Hardening Actions

1. **SSH Daemon Hardening (`/etc/ssh/sshd_config`):** Disabled password-based authentication and direct root password login, enforcing cryptographic key-pair access (`Accepted publickey`).
2. **Automated Intrusion Prevention (`fail2ban`):** Enabled and verified the `sshd` jail to automatically ban repeat brute-force source IPs after threshold failures.
3. **Host Firewall Enforcement (`UFW`):** Verified active ingress rules restricting inbound management ports.
4. **File Integrity Monitoring (`Wazuh FIM`):** Configured and verified cryptographic checksum monitoring (`SHA-256`) on `/etc/ssh/sshd_config`, `/etc/passwd`, and `/etc/shadow` (recorded in `evidence/08-fim-sha256-and-metadata.txt`).

---

## 4. Repository Structure & Evidence Integrity

```text
soc-lab-inc-2026-001/
├── logs/
│   └── auth-log-sample.txt
├── evidence/
│   ├── 07-auth-log-triage-evidence.txt
    └── 08-fim-sha256-and-metadata.txt
│   └── 09-project-1-findings-summary.txt
├── screenshots/
│   ├── 01-wazuh-cis-baseline-score.png
│   ├── 02-wazuh-bruteforce-alert-spike.png
│   ├── 03-wazuh-siem-findings-table.png
│   ├── 04-raw-auth-log-bruteforce.png
│   └── 05-accepted-logins-and-fim-sha256.png
│   └── 06-fail2ban-automated-ip-ban.png
└── SHA256SUMS.txt
