#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
"""
Omnia Network - Agent Completion Notifier for iPhone
Supports:
1. NTFY (Free push notifications on iOS - App Store: 'ntfy')
2. Telegram (Bot message to iPhone)
3. Email (via local Omnia EmailNotifier)
"""
import sys
import os
import json
import urllib.request
import urllib.parse
from datetime import datetime

CONFIG_PATH = os.path.expanduser("~/.config/omnia/notifications.json")

def load_config():
    if os.path.exists(CONFIG_PATH):
        try:
            with open(CONFIG_PATH, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    return {
        # No default topic: ntfy topics are public, so each user picks their own in CONFIG_PATH
        "ntfy_topic": "",
        "telegram_token": "",
        "telegram_chat_id": ""
    }

def save_config(cfg):
    os.makedirs(os.path.dirname(CONFIG_PATH), exist_ok=True)
    with open(CONFIG_PATH, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)

def send_ntfy(topic: str, title: str, message: str, priority: str = "high"):
    url = f"https://ntfy.sh/{topic}"
    req = urllib.request.Request(
        url,
        data=message.encode("utf-8"),
        headers={
            "Title": title,
            "Priority": priority,
            "Tags": "robot,white_check_mark"
        },
        method="POST"
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status in (200, 201)
    except Exception as e:
        print(f"[ERROR] NTFY send failed: {e}")
        return False

def send_telegram(token: str, chat_id: str, text: str):
    if not token or not chat_id:
        return False
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    payload = json.dumps({"chat_id": chat_id, "text": text, "parse_mode": "Markdown"}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST"
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status == 200
    except Exception as e:
        print(f"[ERROR] Telegram send failed: {e}")
        return False

def notify(title: str, message: str):
    cfg = load_config()
    if not cfg.get("ntfy_topic") and not (cfg.get("telegram_token") and cfg.get("telegram_chat_id")):
        print(f"[ERROR] No notification channel configured: set \"ntfy_topic\" (or \"telegram_token\" "
              f"and \"telegram_chat_id\") in {CONFIG_PATH}", file=sys.stderr)
        return False
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    full_message = f"[{timestamp}]\n{message}"
    
    sent = False
    if cfg.get("ntfy_topic"):
        ok = send_ntfy(cfg["ntfy_topic"], title, full_message)
        if ok:
            print(f"[OK] Push notification sent to iPhone via NTFY (Topic: {cfg['ntfy_topic']})")
            sent = True
            
    if cfg.get("telegram_token") and cfg.get("telegram_chat_id"):
        ok_tg = send_telegram(cfg["telegram_token"], cfg["telegram_chat_id"], f"*{title}*\n\n{full_message}")
        if ok_tg:
            print("[OK] Notification sent to iPhone via Telegram")
            sent = True
            
    return sent

if __name__ == "__main__":
    title_arg = sys.argv[1] if len(sys.argv) > 1 else "Omnia Agent Task Terminato"
    msg_arg = sys.argv[2] if len(sys.argv) > 2 else "Tutti i processi agentici e le verifiche sono state completate con successo."
    sys.exit(0 if notify(title_arg, msg_arg) else 1)
