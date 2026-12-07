#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
"""
Omnia Edge Probe - Lightweight Autonomous Network Probe
======================================================
Outbound-only remote agent for monitoring remote hospital branches,
logistics hubs, manufacturing plants, and corporate offices.

Features:
- Zero Inbound Ports: Works behind strict NAT and corporate firewalls.
- Outbound TLS/HTTP: Transmits telemetry directly to central Omnia-Network.
- Multi-Vertical Scanning: Detects medical devices, industrial PLCs,
  Zebra barcode printers (port 9100), and workstations.
- Robust & Lightweight: Runs on Linux, Docker, Raspberry Pi, or Windows.
"""

import os
import sys
import time
import json
import hmac
import socket
import hashlib
import logging
import smtplib
import threading
import subprocess
import urllib.request
import urllib.error
from datetime import datetime, timezone
from email.message import EmailMessage

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [Omnia-Probe] %(message)s"
)
logger = logging.getLogger("omnia_probe")

# Configuration from Environment Variables
OMNIA_SERVER_URL = os.getenv("OMNIA_SERVER_URL", "http://127.0.0.1:8000").rstrip("/")
PROBE_ID = os.getenv("PROBE_ID", socket.gethostname())
TENANT_ID = os.getenv("TENANT_ID", "default")
FACILITY_TYPE = os.getenv("FACILITY_TYPE", "universal")  # healthcare, logistics, manufacturing, corporate
SITE_NAME = os.getenv("SITE_NAME", "Remote Facility Hub")
SUBNET_CIDR = os.getenv("SUBNET_CIDR", "192.168.1.0/24")
SCAN_INTERVAL_SECONDS = int(os.getenv("SCAN_INTERVAL_SECONDS", "60"))
PROBE_AUTH_TOKEN = os.getenv("PROBE_AUTH_TOKEN", "")

# Heartbeat watch: the probe checks GET /api/heartbeat and alerts on its own when Omnia stops answering
HEARTBEAT_INTERVAL_SECONDS = int(os.getenv("HEARTBEAT_INTERVAL_SECONDS", "60"))
HEARTBEAT_FAILURES = int(os.getenv("HEARTBEAT_FAILURES", "3"))
ALERT_SMTP_HOST = os.getenv("ALERT_SMTP_HOST", "")
ALERT_SMTP_PORT = int(os.getenv("ALERT_SMTP_PORT", "587"))
ALERT_SMTP_SECURITY = os.getenv("ALERT_SMTP_SECURITY", "starttls").lower()  # starttls | ssl | none
ALERT_SMTP_USER = os.getenv("ALERT_SMTP_USER", "")
ALERT_SMTP_PASSWORD = os.getenv("ALERT_SMTP_PASSWORD", "")
ALERT_SMTP_FROM = os.getenv("ALERT_SMTP_FROM", "")
ALERT_SMTP_TO = [a.strip() for a in os.getenv("ALERT_SMTP_TO", "").split(",") if a.strip()]
ALERT_WEBHOOK_URL = os.getenv("ALERT_WEBHOOK_URL", "")
ALERT_WEBHOOK_SECRET = os.getenv("ALERT_WEBHOOK_SECRET", "")

# Key ports for vertical device classification
PORT_MAP = {
    9100: ("Stampante Termica/RAW", "Logistica"),
    502: ("PLC Modbus Industrial", "Manifattura"),
    104: ("DICOM Medical PACS", "Sanità"),
    11112: ("DICOM Imaging Lab", "Sanità"),
    80: ("Interfaccia Web HTTP", "Generale"),
    443: ("Interfaccia Web HTTPS", "Generale"),
    22: ("SSH Management", "Infrastruttura"),
    3389: ("RDP Desktop", "Uffici"),
    515: ("LPR Line Printer", "Logistica")
}


def ping_ip(ip: str, timeout_sec: float = 1.0) -> tuple:
    """Esegue un ping ICMP rapido sull'IP target. Restituisce (is_online, latency_ms)."""
    t0 = time.time()
    try:
        # Cross-platform ping (-c 1 per Linux/macOS, -W 1 timeout)
        cmd = ["ping", "-c", "1", "-W", str(int(timeout_sec)), ip]
        res = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        latency = (time.time() - t0) * 1000.0
        return (res.returncode == 0, round(latency, 2))
    except Exception:
        return (False, None)


def test_port(ip: str, port: int, timeout_sec: float = 0.5) -> bool:
    """Verifica se una specifica porta TCP è aperta."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout_sec)
    try:
        res = sock.connect_ex((ip, port))
        sock.close()
        return res == 0
    except Exception:
        return False


def get_mac_from_arp(ip: str) -> str:
    """Tenta di recuperare il MAC address dalla tabella ARP locale di Linux."""
    try:
        with open("/proc/net/arp", "r") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 4 and parts[0] == ip:
                    mac = parts[3].upper()
                    if mac != "00:00:00:00:00:00":
                        return mac
    except Exception:
        pass
    return None


def scan_network_range(cidr: str) -> list:
    """Scansiona l'intervallo specificato per rilevare apparati attivi e le loro caratteristiche."""
    devices = []
    
    # Parsing basilare per /24 (es. 192.168.1.0/24)
    if "/" in cidr:
        base_ip = cidr.split("/")[0]
        octets = base_ip.split(".")[:3]
        prefix = ".".join(octets)
        start_host = 1
        end_host = 254
    else:
        prefix = ".".join(cidr.split(".")[:3])
        start_host = 1
        end_host = 254

    logger.info(f"Avvio scansione su {prefix}.{start_host}-{end_host} (Verticale: {FACILITY_TYPE})...")

    # Scansione sequenziale rapida (in produzione può essere parallelizzata con ThreadPool)
    for host in range(start_host, min(end_host + 1, start_host + 30)):  # Scansiona campionario per test rapido
        ip = f"{prefix}.{host}"
        online, latency = ping_ip(ip, timeout_sec=0.3)
        if online:
            mac = get_mac_from_arp(ip) or f"PRB-{ip.replace('.', '')[-6:]}"
            open_ports = []
            device_type = "Dispositivo Rete"
            department = "Generale"

            # Identifica porte speciali verticali
            for port, (desc_type, dept) in PORT_MAP.items():
                if test_port(ip, port, timeout_sec=0.2):
                    open_ports.append(port)
                    device_type = desc_type
                    department = dept
                    break

            try:
                hostname = socket.gethostbyaddr(ip)[0]
            except Exception:
                hostname = f"Host-{ip.split('.')[-1]}"

            devices.append({
                "ip": ip,
                "mac": mac,
                "hostname": hostname,
                "type": device_type,
                "department": department,
                "status": "Connesso",
                "latency_ms": latency,
                "ports": open_ports
            })

    logger.info(f"Scansione completata: {len(devices)} apparati online rilevati.")
    return devices


def transmit_telemetry(devices: list) -> bool:
    """Trasmette la telemetria rilevata al server Omnia centrale via HTTPS/HTTP."""
    endpoint = f"{OMNIA_SERVER_URL}/api/fleet/probe-ingest"
    payload = {
        "probe_id": PROBE_ID,
        "tenant_id": TENANT_ID,
        "facility_type": FACILITY_TYPE,
        "site_name": SITE_NAME,
        "devices": devices
    }

    data_json = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=data_json,
        headers={
            "Content-Type": "application/json",
            "User-Agent": f"Omnia-Edge-Probe/1.0 ({PROBE_ID})",
            "Authorization": f"Bearer {PROBE_AUTH_TOKEN}" if PROBE_AUTH_TOKEN else ""
        },
        method="POST"
    )

    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            resp_body = resp.read().decode("utf-8")
            logger.info(f"Telemetria trasmessa con successo ({resp.status}): {resp_body}")
            return True
    except urllib.error.URLError as e:
        logger.error(f"Errore connessione al server Omnia ({endpoint}): {e}")
        return False
    except Exception as e:
        logger.error(f"Errore imprevisto trasmissione telemetria: {e}")
        return False


class HeartbeatMonitor:
    """Counts consecutive heartbeat failures. `record(ok)` returns "down" once when the failures
    reach the threshold, "recovered" once when Omnia answers again after that, otherwise None."""

    def __init__(self, threshold: int = 3):
        self.threshold = max(1, threshold)
        self.failures = 0
        self.down = False

    def record(self, ok: bool):
        if ok:
            self.failures = 0
            if self.down:
                self.down = False
                return "recovered"
            return None
        self.failures += 1
        if not self.down and self.failures >= self.threshold:
            self.down = True
            return "down"
        return None


def check_heartbeat(base_url: str, timeout: float = 10.0) -> bool:
    """True when GET /api/heartbeat answers {"ok": true}. A 429 (rate limited) also proves Omnia is up."""
    req = urllib.request.Request(f"{base_url}/api/heartbeat", headers={"User-Agent": f"Omnia-Edge-Probe/1.0 ({PROBE_ID})"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read(4096).decode("utf-8")).get("ok") is True
    except urllib.error.HTTPError as e:
        return e.code == 429
    except Exception:
        return False


def send_webhook(url: str, secret: str, payload: dict, timeout: float = 10.0) -> bool:
    """POSTs the alert as JSON, signed like Omnia's own webhooks: X-Omnia-Signature: sha256=<hex HMAC>."""
    if not url.lower().startswith(("https://", "http://")):
        logger.error("ALERT_WEBHOOK_URL must be an http(s) URL")
        return False
    body = json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json", "User-Agent": f"Omnia-Edge-Probe/1.0 ({PROBE_ID})"}
    if secret:
        headers["X-Omnia-Signature"] = "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data=body, headers=headers, method="POST"), timeout=timeout) as resp:
            return 200 <= resp.status < 300
    except Exception as e:
        logger.error(f"Heartbeat alert webhook failed: {e}")
        return False


def send_email(subject: str, text: str) -> bool:
    if not (ALERT_SMTP_HOST and ALERT_SMTP_TO):
        return False
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = ALERT_SMTP_FROM or ALERT_SMTP_USER or f"omnia-probe@{socket.gethostname()}"
    msg["To"] = ", ".join(ALERT_SMTP_TO)
    msg.set_content(text)
    try:
        if ALERT_SMTP_SECURITY == "ssl":
            server = smtplib.SMTP_SSL(ALERT_SMTP_HOST, ALERT_SMTP_PORT, timeout=15)
        else:
            server = smtplib.SMTP(ALERT_SMTP_HOST, ALERT_SMTP_PORT, timeout=15)
            if ALERT_SMTP_SECURITY == "starttls":
                server.starttls()
        with server:
            if ALERT_SMTP_USER:
                server.login(ALERT_SMTP_USER, ALERT_SMTP_PASSWORD)
            server.send_message(msg)
        return True
    except Exception as e:
        logger.error(f"Heartbeat alert e-mail failed: {e}")
        return False


def heartbeat_alert(kind: str, failures: int) -> dict:
    """The alert sent on "down" / "recovered" (same keys as Omnia's webhook events)."""
    down = kind == "down"
    title = f"Omnia unreachable from probe {PROBE_ID}" if down else f"Omnia reachable again from probe {PROBE_ID}"
    details = (f"{failures} consecutive heartbeat checks of {OMNIA_SERVER_URL}/api/heartbeat failed. "
               "Omnia may be stopped, overloaded or cut off from this site: its own alerts cannot reach you meanwhile."
               if down else f"{OMNIA_SERVER_URL}/api/heartbeat answers again.")
    return {
        "event": "OMNIA_HEARTBEAT_LOST" if down else "OMNIA_HEARTBEAT_RECOVERED",
        "severity": "CRITICAL" if down else "INFO",
        "title": title,
        "details": details,
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "probe_id": PROBE_ID,
        "site_name": SITE_NAME,
    }


def notify(alert: dict) -> bool:
    sent = False
    if ALERT_WEBHOOK_URL:
        sent = send_webhook(ALERT_WEBHOOK_URL, ALERT_WEBHOOK_SECRET, alert) or sent
    if ALERT_SMTP_HOST and ALERT_SMTP_TO:
        sent = send_email(f"[Omnia probe] {alert['title']}", f"{alert['details']}\n\n{alert['timestamp']} - {SITE_NAME}") or sent
    if not sent:
        logger.warning(f"Heartbeat alert not delivered (no channel configured or all failed): {alert['title']}")
    return sent


def heartbeat_loop(stop: threading.Event):
    monitor = HeartbeatMonitor(HEARTBEAT_FAILURES)
    while not stop.is_set():
        ok = check_heartbeat(OMNIA_SERVER_URL)
        if not ok:
            logger.warning(f"Omnia heartbeat failed ({monitor.failures + 1} in a row)")
        change = monitor.record(ok)
        if change:
            notify(heartbeat_alert(change, monitor.failures if change == "down" else HEARTBEAT_FAILURES))
        stop.wait(HEARTBEAT_INTERVAL_SECONDS)


def main():
    logger.info("==================================================")
    logger.info(f"   OMNIA EDGE PROBE v1.0.0 - ACTIVE")
    logger.info(f"   Probe ID:      {PROBE_ID}")
    logger.info(f"   Tenant ID:     {TENANT_ID}")
    logger.info(f"   Sede / Site:   {SITE_NAME}")
    logger.info(f"   Verticale:     {FACILITY_TYPE}")
    logger.info(f"   Central URL:   {OMNIA_SERVER_URL}")
    logger.info(f"   Subnet Range:  {SUBNET_CIDR}")
    logger.info(f"   Frequenza:     ogni {SCAN_INTERVAL_SECONDS}s")
    logger.info(f"   Heartbeat:     ogni {HEARTBEAT_INTERVAL_SECONDS}s, avviso dopo {HEARTBEAT_FAILURES} errori")
    logger.info("==================================================")

    if HEARTBEAT_INTERVAL_SECONDS > 0:
        threading.Thread(target=heartbeat_loop, args=(threading.Event(),), daemon=True, name="omnia-heartbeat").start()

    while True:
        try:
            devices = scan_network_range(SUBNET_CIDR)
            if devices:
                transmit_telemetry(devices)
            else:
                # Invia comunque un heartbeat con lista vuota per mantenere lo stato online
                transmit_telemetry([])
        except KeyboardInterrupt:
            logger.info("Arresto sonda Edge richiesto dall'operatore.")
            sys.exit(0)
        except Exception as e:
            logger.error(f"Errore ciclo sonda: {e}")

        time.sleep(SCAN_INTERVAL_SECONDS)


if __name__ == "__main__":
    main()
