# 🍯 Advanced Python Honeypot

> A multi-service honeypot framework that simulates SSH, HTTP, and FTP servers to detect, log, and analyze attacker behavior in real time.

![Python](https://img.shields.io/badge/Python-3.8%2B-blue?style=flat-square&logo=python)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)
![Services](https://img.shields.io/badge/Services-SSH%20%7C%20HTTP%20%7C%20FTP-orange?style=flat-square)
![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Ubuntu-lightgrey?style=flat-square)

---

## ⚠️ Legal Disclaimer

> This tool is intended **strictly for defensive security research, threat intelligence, and educational purposes** on systems you own or have explicit written authorization to monitor. Unauthorized deployment may violate the Computer Fraud and Abuse Act (CFAA) or equivalent laws in your country. **The author assumes no liability for misuse.**

---

## 📌 Table of Contents

- [Features](#-features)
- [Architecture](#-architecture)
- [Requirements](#-requirements)
- [Installation](#-installation)
- [Configuration](#-configuration)
- [Usage](#-usage)
- [Log Format](#-log-format)
- [Analyzing Logs](#-analyzing-logs)
- [Deploying to a VPS](#-deploying-to-a-vps)
- [Running as a systemd Service](#-running-as-a-systemd-service)
- [Hardening the Host](#-hardening-the-host)
- [Uploading to GitHub](#-uploading-to-github)
- [Contributing](#-contributing)
- [License](#-license)

---

## ✨ Features

- 🔐 **SSH Honeypot** — Realistic SSH handshake via `paramiko`; captures usernames, passwords, and public key fingerprints
- 🌐 **HTTP Honeypot** — Fake web pages mimicking WordPress, phpMyAdmin, and admin panels; logs all requests and POST credentials
- 📁 **FTP Honeypot** — ProFTPD-style banner with USER/PASS capture
- 📊 **Structured JSON Logging** — Every event written to `honeypot_logs/events.json`
- ⚡ **Real-time Console Alerts** — Color-coded live output for every connection and credential attempt
- 🚨 **Brute-force Detection** — Automatic threshold alerts when an IP exceeds a configurable number of attempts
- 🧵 **Multi-threaded** — Handles concurrent connections across all services simultaneously
- 🎭 **Fake Service Banners** — Configurable banners to impersonate real software versions

---

## 🏗 Architecture

```
Internet / Internal Network
          │
  ┌───────▼──────────────────────────┐
  │        Honeypot Server           │
  │  ┌──────────────────────────┐    │
  │  │  SSH Listener  :2222     │    │
  │  │  HTTP Listener :8080     │    │
  │  │  FTP Listener  :2121     │    │
  │  └──────────────────────────┘    │
  │                                  │
  │  Logs → honeypot_logs/           │
  │    ├── events.json               │
  │    └── honeypot.log              │
  └──────────────────────────────────┘
```

---

## 📋 Requirements

- Python 3.8+
- Ubuntu 20.04 / 22.04 LTS (recommended)
- A dedicated VPS or isolated VM (never run on a production machine)

Python dependencies:

```
paramiko==3.4.0
colorama==0.4.6
```

---

## 🔧 Installation

```bash
# 1. Clone the repository
git clone https://github.com/YOUR_USERNAME/python-honeypot.git
cd python-honeypot

# 2. (Optional) Create a virtual environment
python3 -m venv venv
source venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt
```

---

## ⚙️ Configuration

Open `honeypot.py` and edit the `CONFIG` dictionary at the top of the file:

```python
CONFIG = {
    "ssh_port":        2222,        # Port for fake SSH service
    "http_port":       8080,        # Port for fake HTTP service
    "ftp_port":        2121,        # Port for fake FTP service
    "log_dir":         "honeypot_logs",
    "log_file":        "honeypot_logs/events.json",
    "alert_threshold": 3,           # Alert after N events from same IP
    "banner_ssh":  "SSH-2.0-OpenSSH_8.4p1 Ubuntu-6ubuntu2.1",
    "banner_http": "Apache/2.4.51 (Ubuntu)",
    "banner_ftp":  "220 ProFTPD 1.3.6 Server (Debian)",
}
```

### Using Standard Ports (22, 80, 21)

Option A — Run as root (not recommended for production):
```bash
sudo python3 honeypot.py
```

Option B — Use `iptables` port forwarding (recommended):
```bash
sudo iptables -t nat -A PREROUTING -p tcp --dport 22 -j REDIRECT --to-port 2222
sudo iptables -t nat -A PREROUTING -p tcp --dport 80 -j REDIRECT --to-port 8080
sudo iptables -t nat -A PREROUTING -p tcp --dport 21 -j REDIRECT --to-port 2121
```

---

## 🚀 Usage

### Run in foreground (testing)
```bash
python3 honeypot.py
```

### Run in background with screen
```bash
sudo apt install screen -y
screen -S honeypot
python3 honeypot.py

# Detach:   Ctrl+A then D
# Reattach: screen -r honeypot
```

### Expected console output
```
╔══════════════════════════════════════╗
║     ADVANCED PYTHON HONEYPOT v1.0    ║
║   For defensive research use only    ║
╚══════════════════════════════════════╝

[+] SSH Honeypot  listening on port 2222
[+] HTTP Honeypot listening on port 8080
[+] FTP Honeypot  listening on port 2121

[2025-04-12T10:22:33Z] CONNECTION from 185.220.101.42:54312 → {'service': 'SSH'}
[2025-04-12T10:22:34Z] CREDENTIAL_ATTEMPT from 185.220.101.42:2222 → {'username': 'root', 'password': 'admin123'}
⚠  ALERT: 185.220.101.42 has 3 events! Possible brute-force.
```

---

## 📄 Log Format

All events are saved as newline-delimited JSON in `honeypot_logs/events.json`:

```json
{
  "timestamp":    "2025-04-12T10:22:33Z",
  "event_type":   "credential_attempt",
  "attacker_ip":  "185.220.101.42",
  "service_port": 2222,
  "service":      "SSH",
  "username":     "root",
  "password":     "admin123",
  "password_hash": "240be518fabd..."
}
```

| Event Type          | Description                              |
|---------------------|------------------------------------------|
| `connection`        | Initial TCP connection established       |
| `credential_attempt`| Username + password submitted            |
| `pubkey_attempt`    | SSH public key login attempted           |
| `http_request`      | HTTP GET or POST received                |
| `ftp_command`       | FTP command sent by client               |

---

## 🔍 Analyzing Logs

```bash
# Watch events live
tail -f honeypot_logs/events.json

# Top attacker IPs
cat honeypot_logs/events.json | python3 -c "
import sys, json, collections
ips = [json.loads(l)['attacker_ip'] for l in sys.stdin]
for ip, n in collections.Counter(ips).most_common(20):
    print(f'{n:5d}  {ip}')
"

# Show all captured credentials
cat honeypot_logs/events.json | python3 -c "
import sys, json
for line in sys.stdin:
    e = json.loads(line)
    if e['event_type'] == 'credential_attempt':
        print(f\"{e['attacker_ip']}  {e.get('username','')} / {e.get('password','')}\")
"

# Count events by service
cat honeypot_logs/events.json | python3 -c "
import sys, json, collections
svcs = [json.loads(l).get('service','unknown') for l in sys.stdin]
print(collections.Counter(svcs))
"
```

---

## 🌐 Deploying to a VPS

**Recommended providers:** DigitalOcean, Vultr, Linode, AWS EC2 (t2.micro free tier)

```bash
# 1. Provision Ubuntu 22.04 VPS and SSH in
ssh root@YOUR_VPS_IP

# 2. Update system
apt update && apt upgrade -y
apt install python3 python3-pip git screen ufw -y

# 3. Clone and install
git clone https://github.com/YOUR_USERNAME/python-honeypot.git
cd python-honeypot
pip3 install -r requirements.txt

# 4. Open honeypot ports in firewall
ufw allow 2222/tcp
ufw allow 8080/tcp
ufw allow 2121/tcp
ufw enable

# 5. Also open ports in your cloud provider's security group panel
#    (DigitalOcean → Networking → Firewalls, AWS → Security Groups, etc.)

# 6. Launch
python3 honeypot.py
```

---

## 🔁 Running as a systemd Service

```bash
sudo nano /etc/systemd/system/honeypot.service
```

Paste the following (update paths as needed):

```ini
[Unit]
Description=Advanced Python Honeypot
After=network.target

[Service]
User=ubuntu
WorkingDirectory=/home/ubuntu/python-honeypot
ExecStart=/usr/bin/python3 /home/ubuntu/python-honeypot/honeypot.py
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable honeypot
sudo systemctl start honeypot

# Check status
sudo systemctl status honeypot

# View live logs
journalctl -u honeypot -f
```

---

## 🔒 Hardening the Host

```bash
# Disable password auth on real SSH
sudo nano /etc/ssh/sshd_config
# → PasswordAuthentication no
# → PermitRootLogin no
sudo systemctl restart sshd

# Block outbound traffic from honeypot (prevents attacker pivot)
sudo ufw default deny outgoing
sudo ufw allow out 53    # DNS
sudo ufw allow out 443   # HTTPS (for updates)

# Install fail2ban to protect your real admin SSH access
sudo apt install fail2ban -y
```

---

## 📤 Uploading to GitHub

Follow these steps to publish this project to your own GitHub account:

```bash
# Step 1 — Initialize git in the project folder
cd python-honeypot
git init

# Step 2 — Create a .gitignore to exclude logs and sensitive data
cat > .gitignore << 'EOF'
honeypot_logs/
__pycache__/
*.pyc
*.pyo
venv/
.env
EOF

# Step 3 — Stage all files
git add .

# Step 4 — Make your first commit
git commit -m "Initial commit: Advanced Python Honeypot"

# Step 5 — Go to github.com → New Repository
#           Name it: python-honeypot
#           Set to Public or Private
#           Do NOT initialize with README (you already have one)

# Step 6 — Link your local repo to GitHub
git remote add origin https://github.com/YOUR_USERNAME/python-honeypot.git

# Step 7 — Push to GitHub
git branch -M main
git push -u origin main
```

### After uploading, add these to your GitHub repo page:
- **Description:** `Advanced multi-service Python honeypot for SSH, HTTP, and FTP threat intelligence`
- **Topics:** `python honeypot cybersecurity blue-team ssh ftp http threat-intelligence`
- **Website:** (optional) link to your blog or writeup

---

## 🤝 Contributing

Pull requests are welcome! For major changes, please open an issue first to discuss what you'd like to change.

1. Fork the repository
2. Create your feature branch: `git checkout -b feature/add-telnet-honeypot`
3. Commit your changes: `git commit -m 'Add Telnet honeypot service'`
4. Push to the branch: `git push origin feature/add-telnet-honeypot`
5. Open a Pull Request

---

## 📜 License

This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details.

---

> Built for the security community. Use responsibly. 🛡️
