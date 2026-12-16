# Testing the detection and the response

Run the attacks from **Kali** against a target. Keep the dashboard open on **Alert
Management**. An alert appears
a few seconds after the attack ends (Suricata writes a connection when it closes).

| Attack | Command (Kali) | Expected alert |
|---|---|---|
| Port Scan | `nmap -p 1-1000 192.168.50.20` | **Port Scan**, Medium (15 or more ports in 60 s) |
| Brute Force (SSH) | `hydra -l ubuntu -P /usr/share/wordlists/rockyou.txt -t 4 ssh://192.168.50.20 -f` (stop with Ctrl+C after a minute) | **Brute Force**, High (5 failed logins in 60 s) |
| Brute Force on Windows | try 6 wrong passwords: `ssh csadmin@192.168.50.30` | **Brute Force** against Windows 10 |

Change the target to test the other machines (Ubuntu `.20`, Windows `.30`, N+ `.40`).
If a second scan comes more than about 15 seconds after the first one, it gets its own alert.

## What to check

1. The alert appears in **Alert Management** and on the Dashboard (the side bar counter goes up).
2. In **Details**: the rule that matched, the evidence (connections, failed logins) and the history.

## Response

1. Open the alert, press **Block source IP**, confirm.
2. After about 10 seconds, from Kali: `ping -c 3 -W 2 <target>` must show 100% packet loss.
   The alert shows *Blocked on <target>*.
3. Press **Unblock source IP**: the ping works again.
4. Linux: `sudo iptables -L INPUT -n | grep DROP` shows the rule. Delete it by hand
   (`sudo iptables -D INPUT -s 192.168.50.50 -j DROP`); within 30 seconds the agent puts it
   back. A reboot of the target keeps the block too.
5. The host PC (`192.168.50.1`) cannot be blocked: the button is disabled for it.

## Sensor redundancy

1. Turn off the Ubuntu VM, scan another target from Kali: the alert still appears
   (the connections come from the sensor on N+; **Network Traffic → Sensor** shows
   `192.168.50.40`).
2. Both sensors on: each connection is listed once.
