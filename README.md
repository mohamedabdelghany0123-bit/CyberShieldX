# CyberShield X - Term 1 edition

A security monitoring platform built in a VMware lab. Agents on the protected machines and a
Suricata network sensor send their data to one backend. Fixed detection rules find
**Brute Force** and **Port Scan** attacks, a web dashboard shows everything, and the analyst
can **approve a response** (block the attacker's IP). Nothing is blocked without approval.

```
 Monitoring ──► Attack detection ──► Dashboard ──► Approved response
 agents +        Brute Force,         alerts, network  block / unblock
 Suricata        Port Scan (rules)    traffic         after approval
```

This is the reduced copy made for the **first-term discussion**. The full version (kept
separately) is for the final discussion.

| In this edition | Planned for term 2 (full version) |
|---|---|
| Brute Force and Port Scan, detected by fixed rules | AI detection (Random Forest), DoS and more attacks |
| Agents, Suricata sensors (main + standby), network traffic page | SSH session list and Close session, logins log, new-item marks and sound |
| Alert list, details, status, block / unblock with approval | Notes, bulk actions, reports, detection page |
| Block survives a reboot (Linux) | Automatic response by severity, host isolation, cloud |

## 1. The lab

| Machine | Address | Role |
|---|---|---|
| Host PC (Windows) | `192.168.72.1` (NAT) and `192.168.50.1` | Backend and dashboard. Never blocked |
| Ubuntu | `192.168.50.20` | Protected, **main Suricata sensor**, Linux agent |
| Windows 10 | `192.168.50.30` | Protected, Windows agent (SSH enabled) |
| N+ (Ubuntu 22.04) | `192.168.50.40` | Protected, Linux agent, **standby sensor** |
| Kali | `192.168.50.50` | Attacker for testing |

Agents talk to the backend on `http://192.168.72.1:8000` (VMware NAT), so the project does
not depend on Wi-Fi.

## 2. Folder

```
server/   main.py (backend), dashboard.html, windows-agent.ps1, setup.ps1, start-server.ps1, requirements.txt
agents/   linux/ (agent.py, install-agent.sh), windows/README.md
docs/     lab-setup.md (Suricata, Windows, VMware), testing.md (attack commands)
```

## 3. Run the backend and dashboard

Python 3.10+ on the host PC (tick "Add to PATH"). No AI model or dataset is needed.

```powershell
cd server
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass   # every new PowerShell window
.\setup.ps1            # once
.\start-server.ps1     # every time, asks for the API key
```

Windows blocks scripts by default (`running scripts is disabled on this system`). The
`Set-ExecutionPolicy` line allows them in the current window only and changes nothing else.
Without it you can run one script like this:
`powershell -ExecutionPolicy Bypass -File .\start-server.ps1`.

Open `http://192.168.72.1:8000/dashboard` and enter the key. The API key is a password you
choose (letters, numbers, `-`, `_`); use the same key for the dashboard and every agent, and
never put it in a shared file. The database `cybershield.db` is created next to `main.py`.

## 4. Install the agents

Linux (Ubuntu, N+), from the host PC:

```powershell
scp agents\linux\agent.py agents\linux\install-agent.sh ubuntu@192.168.50.20:~/
ssh -t ubuntu@192.168.50.20 "sudo bash ~/install-agent.sh 192.168.50.20"
```

For N+ use `analyst@192.168.50.40` and `192.168.50.40`. Windows: `agents/windows/README.md`.
When it works, **Agents** shows each machine Online and the side bar `Agents online: 3 / 3`.

## 5. How it works

- **Collected:** SSH / Windows logins (agents, used as alert evidence) and connections
  (Suricata flows).
- **Detected (rules in `main.py`):** Brute Force = 5 failed logins from one source to one
  target within 60 s (High). Port Scan = 15 different ports within 60 s (Medium).
  Each alert stores its evidence and a MITRE ATT&CK ID (T1110, T1046).
- **Two sensors:** a connection seen by both is stored once; if one is off the other continues.
- **Responded:** on an alert press **Block source IP** and confirm. The agent adds an
  `iptables` rule (Linux) or a Windows Firewall rule. **Unblock** removes it. The host PC,
  the server and the targets cannot be blocked. Linux agents restore missing blocks every 30 s.

## 6. Dashboard

| Page | Content |
|---|---|
| Dashboard (light theme) | KPIs, activity chart, alerts that need attention |
| Network Traffic | Connections recorded by the Suricata sensors, linked to the alert they belong to |
| Alert Management | Alert list with filters; details: reason, evidence (failed logins and connections), block / unblock, status, history |
| Agents | Which machines are online |

## 7. Testing

See `docs/testing.md` (nmap for Port Scan, hydra for Brute Force, block / unblock,
sensor redundancy).

## 8. Troubleshooting

| Symptom | Fix |
|---|---|
| `running scripts is disabled on this system` | Run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` in that window, then the script again |
| Agent log `HTTP Error 401` | Wrong key at install: install again with the exact key |
| Agent Offline | Is the server on `192.168.72.1:8000`? `journalctl -u cybershield-agent -n 20` |
| No flows / no Port Scan alert | `systemctl is-active suricata`; see `docs/lab-setup.md` |
| Alert about a minute late | Keep `flow-timeouts: tcp: closed: 3` in Suricata |
| Lock screen after refresh | Normal: the key lives in memory only |

## Cloud architecture (AWS)

The cloud part is provisioned with Terraform and is planned for the full version (term 2).

![Cloud architecture](docs/cybershield-cloud-architecture.png)
