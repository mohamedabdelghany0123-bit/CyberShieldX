# Lab setup

What was configured in the lab, so that it can be rebuilt. Adapt the addresses and
interface names to your own VMware network.

## 1. VMware networks

- Every VM has **two adapters**: one on the **NAT network** (`192.168.72.0/24`, gives the
  VM internet and a path to the backend at `192.168.72.1`) and one on the **attack
  network** (`192.168.50.0/24`, a separate virtual network shared by the targets, the
  sensors and Kali).
- The host PC has an address on both: `192.168.72.1` and `192.168.50.1`.
- A sensor VM must be able to **see traffic between other VMs** on the attack network.
  Check on the sensor (replace the interface and addresses). From another VM, ping a
  third one while this runs; you must see packets that do not involve the sensor:

  ```bash
  sudo tcpdump -ni <attack-interface> -c 10 'icmp and not host <sensor-ip>'
  ```

## 2. Suricata (network sensor)

Installed on **Ubuntu `192.168.50.20`** (main sensor) and on **N+ `192.168.50.40`**
(standby sensor). Only the connection records (`flow` events in `eve.json`) are used by
the project; the agent on the same VM reads `/var/log/suricata/eve.json` and sends them.

```bash
sudo apt-get install -y suricata
sudo suricata-update -o /etc/suricata/rules      # downloads the free rule set
```

Edit `/etc/suricata/suricata.yaml` (keep a `.bak` copy first):

| Setting | Value | Why |
|---|---|---|
| `af-packet:` → `- interface:` | the attack-network interface (for example `ens34`) | The default `eth0` usually does not exist |
| `flow-timeouts:` → `tcp:` → `closed:` | `3` (default 60) | Suricata writes a flow only after its timeout. With 60 an alert came about 90 seconds after the attack |
| `flow-timeouts:` → `tcp:` → `emergency-closed:` | `1` (must be lower than `closed`) | Otherwise Suricata warns |
| `eve-log:` → `types:` contains `- flow` | (already on by default) | The source of the network data |

Check and start:

```bash
sudo suricata -T -c /etc/suricata/suricata.yaml    # must end with: successfully loaded
sudo systemctl enable --now suricata
```

The first start takes about a minute (it loads the rules). Two sensors are fine: the
backend stores a connection seen by both only once (same connection, start time within
10 seconds). Keep the clocks of the VMs close to each other.

## 3. Linux targets (Ubuntu, N+)

- OpenSSH server running (`ssh.service`); the agent reads the SSH log with `journalctl -u ssh`.
- Install the agent with `agents/linux/install-agent.sh` (section 4 of the README).
- Blocking uses `iptables`, so the agent runs as root (systemd service).

## 4. Windows target (`192.168.50.30`)

- **OpenSSH Server** installed and running, so that you can log in with SSH like on the
  Linux machines. Use a local administrator account (we used `csadmin`). A machine joined
  to a domain whose controller is unreachable made the SSH logins fail: use a workgroup
  machine for the lab.
- The agent reads two sources: the **OpenSSH operational event log**
  (`Applications and Services Logs → OpenSSH → Operational`, the line
  `sshd: Accepted password for <user> from <ip> port <n> ssh2` and the failed ones) and
  the **Security log** (events 4624 / 4625 for network and RDP logons; SSH logons show an
  empty source address there, so they come from the OpenSSH log). It switches on the
  Logon audit policy (success and failure) itself.
- Install with `-Install` (README section 4). It runs as SYSTEM from
  `C:\Program Files\CyberShield\` and keeps the key there, readable by administrators only.
- Blocking creates an inbound Windows Firewall rule per blocked address.

## 5. Kali (attacker)

`nmap`, `hydra` and `hping3` (`sudo apt install nmap hydra hping3`). For the normal-traffic
script create a key and allow it on the Linux targets:
`ssh-keygen -t ed25519 -f ~/.ssh/cybershield_lab` and `ssh-copy-id -i ~/.ssh/cybershield_lab.pub`
for each Linux target. Remove the key when you finish.
