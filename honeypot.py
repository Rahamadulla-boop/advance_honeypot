"""
Advanced Multi-Service Honeypot
================================
Simulates SSH, HTTP, and FTP services to detect and log attacker behavior.
FOR DEFENSIVE / RESEARCH USE ONLY.

Requirements:
    pip install paramiko twisted colorama
"""

import socket
import threading
import logging
import json
import os
import time
import datetime
import hashlib
import base64
from pathlib import Path
import paramiko
from colorama import Fore, Style, init

init(autoreset=True)

# ─────────────────────────────────────────────
# CONFIG
# ─────────────────────────────────────────────
CONFIG = {
    "ssh_port": 2222,
    "http_port": 8080,
    "ftp_port": 2121,
    "log_dir": "honeypot_logs",
    "log_file": "honeypot_logs/events.json",
    "alert_threshold": 3,       # alert after N failed attempts from same IP
    "banner_ssh": "SSH-2.0-OpenSSH_8.4p1 Ubuntu-6ubuntu2.1",
    "banner_http": "Apache/2.4.51 (Ubuntu)",
    "banner_ftp": "220 ProFTPD 1.3.6 Server (Debian)",
    "fake_hostname": "prod-db-01",
}

# ─────────────────────────────────────────────
# LOGGING SETUP
# ─────────────────────────────────────────────
Path(CONFIG["log_dir"]).mkdir(exist_ok=True)

logger = logging.getLogger("honeypot")
logger.setLevel(logging.DEBUG)
fh = logging.FileHandler(f"{CONFIG['log_dir']}/honeypot.log")
fh.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
logger.addHandler(fh)

# In-memory tracker: IP → attempt count
attack_tracker: dict[str, list] = {}

def log_event(event_type: str, ip: str, port: int, data: dict):
    """Write a structured JSON event to the log file and console."""
    event = {
        "timestamp": datetime.datetime.utcnow().isoformat() + "Z",
        "event_type": event_type,
        "attacker_ip": ip,
        "service_port": port,
        **data,
    }
    with open(CONFIG["log_file"], "a") as f:
        f.write(json.dumps(event) + "\n")

    # Track per-IP
    if ip not in attack_tracker:
        attack_tracker[ip] = []
    attack_tracker[ip].append(event)

    # Console alert
    color = Fore.RED if event_type == "credential_attempt" else Fore.YELLOW
    print(f"{color}[{event['timestamp']}] {event_type.upper()} from {ip}:{port} → {data}{Style.RESET_ALL}")

    # Threshold alert
    if len(attack_tracker[ip]) >= CONFIG["alert_threshold"]:
        print(f"{Fore.MAGENTA}⚠  ALERT: {ip} has {len(attack_tracker[ip])} events! Possible brute-force.{Style.RESET_ALL}")
        logger.warning(f"THRESHOLD ALERT: {ip} — {len(attack_tracker[ip])} events")

    logger.info(json.dumps(event))


# ─────────────────────────────────────────────
# SSH HONEYPOT
# ─────────────────────────────────────────────
class FakeSSHServer(paramiko.ServerInterface):
    def __init__(self, client_ip: str):
        self.client_ip = client_ip
        self.event = threading.Event()

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_auth_password(self, username: str, password: str):
        log_event("credential_attempt", self.client_ip, CONFIG["ssh_port"], {
            "service": "SSH",
            "username": username,
            "password": password,
            "password_hash": hashlib.sha256(password.encode()).hexdigest(),
        })
        # Always deny — we just want to capture credentials
        return paramiko.AUTH_FAILED

    def check_auth_publickey(self, username, key):
        log_event("pubkey_attempt", self.client_ip, CONFIG["ssh_port"], {
            "service": "SSH",
            "username": username,
            "key_type": key.get_name(),
            "key_fingerprint": key.get_fingerprint().hex(),
        })
        return paramiko.AUTH_FAILED

    def get_allowed_auths(self, username):
        return "password,publickey"


def handle_ssh_client(client_socket: socket.socket, client_addr):
    ip, port = client_addr
    log_event("connection", ip, CONFIG["ssh_port"], {"service": "SSH"})
    try:
        transport = paramiko.Transport(client_socket)
        transport.local_version = CONFIG["banner_ssh"]
        host_key = paramiko.RSAKey.generate(2048)
        transport.add_server_key(host_key)
        server = FakeSSHServer(ip)
        transport.start_server(server=server)
        # Keep connection alive briefly to capture more attempts
        time.sleep(5)
        transport.close()
    except Exception as e:
        logger.debug(f"SSH handler error ({ip}): {e}")
    finally:
        client_socket.close()


def start_ssh_honeypot():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", CONFIG["ssh_port"]))
    sock.listen(100)
    print(f"{Fore.GREEN}[+] SSH Honeypot listening on port {CONFIG['ssh_port']}{Style.RESET_ALL}")
    while True:
        try:
            client, addr = sock.accept()
            t = threading.Thread(target=handle_ssh_client, args=(client, addr), daemon=True)
            t.start()
        except Exception as e:
            logger.error(f"SSH accept error: {e}")


# ─────────────────────────────────────────────
# HTTP HONEYPOT
# ─────────────────────────────────────────────
FAKE_HTTP_PAGES = {
    "/": "<html><body><h1>Apache2 Ubuntu Default Page</h1></body></html>",
    "/admin": "<html><body><h1>Admin Login</h1><form method='POST'><input name='user'/><input name='pass' type='password'/><button>Login</button></form></body></html>",
    "/wp-login.php": "<html><body><h1>WordPress Login</h1><form method='POST'><input name='log'/><input name='pwd' type='password'/><button>Log In</button></form></body></html>",
    "/phpmyadmin": "<html><body><h1>phpMyAdmin</h1></body></html>",
}

def handle_http_client(conn: socket.socket, addr):
    ip = addr[0]
    try:
        raw = conn.recv(4096).decode("utf-8", errors="replace")
        if not raw:
            return

        lines = raw.split("\r\n")
        request_line = lines[0] if lines else ""
        headers = {}
        for line in lines[1:]:
            if ": " in line:
                k, v = line.split(": ", 1)
                headers[k] = v

        method, path, *_ = (request_line.split() + ["", ""])[:3]
        body = raw.split("\r\n\r\n", 1)[1] if "\r\n\r\n" in raw else ""

        log_event("http_request", ip, CONFIG["http_port"], {
            "service": "HTTP",
            "method": method,
            "path": path,
            "user_agent": headers.get("User-Agent", ""),
            "body": body[:500],
        })

        # Parse POST credentials
        if method == "POST" and body:
            log_event("credential_attempt", ip, CONFIG["http_port"], {
                "service": "HTTP",
                "path": path,
                "post_data": body[:500],
            })

        content = FAKE_HTTP_PAGES.get(path, "<html><body><h1>404 Not Found</h1></body></html>")
        status = "200 OK" if path in FAKE_HTTP_PAGES else "404 Not Found"
        response = (
            f"HTTP/1.1 {status}\r\n"
            f"Server: {CONFIG['banner_http']}\r\n"
            f"Content-Type: text/html\r\n"
            f"Content-Length: {len(content)}\r\n"
            f"Connection: close\r\n\r\n"
            f"{content}"
        )
        conn.sendall(response.encode())
    except Exception as e:
        logger.debug(f"HTTP handler error ({ip}): {e}")
    finally:
        conn.close()


def start_http_honeypot():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", CONFIG["http_port"]))
    sock.listen(100)
    print(f"{Fore.GREEN}[+] HTTP Honeypot listening on port {CONFIG['http_port']}{Style.RESET_ALL}")
    while True:
        try:
            conn, addr = sock.accept()
            t = threading.Thread(target=handle_http_client, args=(conn, addr), daemon=True)
            t.start()
        except Exception as e:
            logger.error(f"HTTP accept error: {e}")


# ─────────────────────────────────────────────
# FTP HONEYPOT
# ─────────────────────────────────────────────
def handle_ftp_client(conn: socket.socket, addr):
    ip = addr[0]
    log_event("connection", ip, CONFIG["ftp_port"], {"service": "FTP"})
    try:
        conn.sendall(f"{CONFIG['banner_ftp']}\r\n".encode())
        username = None
        while True:
            data = conn.recv(1024).decode("utf-8", errors="replace").strip()
            if not data:
                break
            cmd = data.split(" ", 1)
            command = cmd[0].upper()
            arg = cmd[1] if len(cmd) > 1 else ""

            if command == "USER":
                username = arg
                conn.sendall(b"331 Password required\r\n")
            elif command == "PASS":
                log_event("credential_attempt", ip, CONFIG["ftp_port"], {
                    "service": "FTP",
                    "username": username,
                    "password": arg,
                })
                conn.sendall(b"530 Login incorrect\r\n")
                break
            elif command == "QUIT":
                conn.sendall(b"221 Goodbye\r\n")
                break
            else:
                log_event("ftp_command", ip, CONFIG["ftp_port"], {
                    "service": "FTP",
                    "command": command,
                    "argument": arg,
                })
                conn.sendall(b"500 Unknown command\r\n")
    except Exception as e:
        logger.debug(f"FTP handler error ({ip}): {e}")
    finally:
        conn.close()


def start_ftp_honeypot():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", CONFIG["ftp_port"]))
    sock.listen(100)
    print(f"{Fore.GREEN}[+] FTP Honeypot listening on port {CONFIG['ftp_port']}{Style.RESET_ALL}")
    while True:
        try:
            conn, addr = sock.accept()
            t = threading.Thread(target=handle_ftp_client, args=(conn, addr), daemon=True)
            t.start()
        except Exception as e:
            logger.error(f"FTP accept error: {e}")


# ─────────────────────────────────────────────
# STATS REPORTER (runs every 60s)
# ─────────────────────────────────────────────
def stats_reporter():
    while True:
        time.sleep(60)
        if not attack_tracker:
            continue
        print(f"\n{Fore.CYAN}══════ HONEYPOT STATS ══════")
        for ip, events in sorted(attack_tracker.items(), key=lambda x: -len(x[1])):
            types = {}
            for e in events:
                types[e["event_type"]] = types.get(e["event_type"], 0) + 1
            print(f"  {ip:20s} → {len(events)} events | {types}")
        print(f"══════════════════════════{Style.RESET_ALL}\n")


# ─────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────
if __name__ == "__main__":
    print(f"""
{Fore.CYAN}╔══════════════════════════════════════╗
║     ADVANCED PYTHON HONEYPOT v1.0    ║
║   For defensive research use only    ║
╚══════════════════════════════════════╝{Style.RESET_ALL}
""")

    services = [
        threading.Thread(target=start_ssh_honeypot,  daemon=True, name="SSH"),
        threading.Thread(target=start_http_honeypot, daemon=True, name="HTTP"),
        threading.Thread(target=start_ftp_honeypot,  daemon=True, name="FTP"),
        threading.Thread(target=stats_reporter,       daemon=True, name="Stats"),
    ]
    for s in services:
        s.start()
        time.sleep(0.2)

    print(f"{Fore.YELLOW}All services running. Logs → {CONFIG['log_file']}{Style.RESET_ALL}")
    print(f"{Fore.YELLOW}Press Ctrl+C to stop.{Style.RESET_ALL}\n")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print(f"\n{Fore.RED}Shutting down honeypot.{Style.RESET_ALL}")
