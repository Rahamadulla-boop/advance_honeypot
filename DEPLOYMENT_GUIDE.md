# Advanced Python Honeypot — Deployment Guide

## ⚠️ Legal Warning
Only deploy on systems **you own or have explicit written authorization to test**.
Unauthorized honeypots may violate the Computer Fraud and Abuse Act (CFAA) or local laws.

---

## Architecture Overview

```
Internet / Network
       │
  ┌────▼────────────────────────────────┐
  │  Honeypot VM (isolated)             │
  │  ├── SSH Listener   (port 2222)     │
  │  ├── HTTP Listener  (port 8080)     │
  │  └── FTP Listener   (port 2121)     │
  │                                     │
  │  Logs → honeypot_logs/events.json  │
  └─────────────────────────────────────┘
```

---

## Step 1 — Set Up an Isolated VM

**Recommended: Use a cloud VPS (DigitalOcean, AWS EC2, Vultr, Linode)**

> Never run a honeypot on your main machine or production network.

```bash
# On Ubuntu 22.04 LTS (recommended)
sudo apt update && sudo apt upgrade -y
sudo apt install python3 python3-pip git -y
```

---

## Step 2 — Install Dependencies

```bash
pip3 install paramiko colorama
```

---

## Step 3 — Configure the Honeypot

Edit the `CONFIG` dict at the top of `honeypot.py`:

| Setting             | Description                                  |
|---------------------|----------------------------------------------|
| `ssh_port`          | Port for fake SSH (default: 2222)            |
| `http_port`         | Port for fake HTTP (default: 8080)           |
| `ftp_port`          | Port for fake FTP (default: 2121)            |
| `alert_threshold`   | Alert after N events from same IP            |
| `banner_ssh/http/ftp` | Fake service banners shown to attackers    |

To use **standard ports** (22, 80, 21) you must run as root:
```bash
sudo python3 honeypot.py
```
Or use iptables port-forwarding (recommended):
```bash
sudo iptables -t nat -A PREROUTING -p tcp --dport 22  -j REDIRECT --to-port 2222
sudo iptables -t nat -A PREROUTING -p tcp --dport 80  -j REDIRECT --to-port 8080
sudo iptables -t nat -A PREROUTING -p tcp --dport 21  -j REDIRECT --to-port 2121
```

---

## Step 4 — Open Firewall Ports

### On the server (UFW):
```bash
sudo ufw allow 2222/tcp   # SSH honeypot
sudo ufw allow 8080/tcp   # HTTP honeypot
sudo ufw allow 2121/tcp   # FTP honeypot
sudo ufw enable
```

### On cloud provider:
Go to your VPS security group / firewall rules and allow **inbound** TCP traffic on ports 2222, 8080, 2121.

---

## Step 5 — Launch the Honeypot

### Foreground (testing):
```bash
python3 honeypot.py
```

### Background with `screen` (production):
```bash
sudo apt install screen -y
screen -S honeypot
python3 honeypot.py
# Detach: Ctrl+A then D
# Reattach: screen -r honeypot
```

### As a systemd service (best for production):
```bash
sudo nano /etc/systemd/system/honeypot.service
```
Paste:
```ini
[Unit]
Description=Python Honeypot
After=network.target

[Service]
User=ubuntu
WorkingDirectory=/home/ubuntu/honeypot
ExecStart=/usr/bin/python3 /home/ubuntu/honeypot/honeypot.py
Restart=always

[Install]
WantedBy=multi-user.target
```
Then:
```bash
sudo systemctl daemon-reload
sudo systemctl enable honeypot
sudo systemctl start honeypot
sudo systemctl status honeypot
```

---

## Step 6 — Monitor Logs

```bash
# Watch events live
tail -f honeypot_logs/events.json | python3 -m json.tool

# Count unique attacker IPs
cat honeypot_logs/events.json | python3 -c "
import sys, json, collections
ips = [json.loads(l)['attacker_ip'] for l in sys.stdin]
for ip, count in collections.Counter(ips).most_common(20):
    print(f'{count:5d}  {ip}')
"

# Show all harvested credentials
cat honeypot_logs/events.json | python3 -c "
import sys, json
for line in sys.stdin:
    e = json.loads(line)
    if e['event_type'] == 'credential_attempt':
        print(e)
"
```

---

## Step 7 — Harden the Host

Your honeypot machine should be locked down so attackers can't pivot from it:

```bash
# Disable actual SSH login (use console/VNC instead)
sudo nano /etc/ssh/sshd_config
# Set: PasswordAuthentication no
# Set: PermitRootLogin no

# Install fail2ban to protect real SSH (port 22 admin access)
sudo apt install fail2ban -y

# Restrict outbound traffic — honeypots should NOT call home for attackers
sudo ufw default deny outgoing
sudo ufw allow out 53   # DNS
sudo ufw allow out 443  # HTTPS (for updates)
```

---

## Understanding the Log Format

Each event in `events.json` looks like:
```json
{
  "timestamp": "2025-04-12T10:22:33Z",
  "event_type": "credential_attempt",
  "attacker_ip": "185.220.101.42",
  "service_port": 2222,
  "service": "SSH",
  "username": "root",
  "password": "admin123",
  "password_hash": "abc123..."
}
```

**Event types:**
- `connection` — initial TCP connection
- `credential_attempt` — username/password submitted
- `pubkey_attempt` — SSH key-based login tried
- `http_request` — web request received
- `ftp_command` — FTP command sent

---

## Advanced Extensions

| Feature | How to Add |
|---------|-----------|
| Email alerts | Use `smtplib` to send on threshold breach |
| GeoIP lookup | Add `pip install geoip2` and MaxMind DB |
| Telegram bot | Send events via Telegram Bot API |
| Dashboard | Pipe `events.json` into Grafana + Loki |
| More services | Add MySQL (3306), RDP (3389), Telnet (23) listeners |

---

## Ethical Checklist

- [ ] You own the server or have written authorization
- [ ] The honeypot is isolated from production systems
- [ ] You are NOT storing data that could endanger real users
- [ ] You comply with local data retention laws (GDPR, etc.)
- [ ] You will report critical findings to relevant authorities
