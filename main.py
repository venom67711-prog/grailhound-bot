import hashlib
import hmac
import html
import json
import logging
import os
import threading
import time
from collections import OrderedDict
from pathlib import Path

import requests
from flask import Flask, jsonify, request

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger(__name__)

app = Flask(__name__)

TELEGRAM_BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
TELEGRAM_CHAT_ID = os.environ.get("TELEGRAM_CHAT_ID", "").strip()
ADMIN_CHAT_ID = os.environ.get("ADMIN_CHAT_ID", "").strip()
GRAILHOUND_SIGNING_KEY = os.environ.get("GRAILHOUND_SIGNING_KEY", "").strip()

USERS_FILE = Path("allowed_users.json")

ZERO_DECIMAL_CURRENCIES = {
    "BIF", "CLP", "DJF", "GNF", "ISK", "JPY", "KMF", "KRW",
    "PYG", "RWF", "UGX", "VND", "VUV", "XAF", "XOF", "XPF",
}
THREE_DECIMAL_CURRENCIES = {"BHD", "IQD", "JOD", "KWD", "LYD", "OMR", "TND"}

MAX_SEEN_IDS = 1000
seen_notifications: OrderedDict[tuple[str, str], None] = OrderedDict()
state_lock = threading.Lock()


def parse_initial_state() -> tuple[str, set[str]]:
    env_ids = [item.strip() for item in TELEGRAM_CHAT_ID.split(",") if item.strip()]
    admin_id = ADMIN_CHAT_ID or (env_ids[0] if env_ids else "")
    users = set(env_ids)
    if admin_id:
        users.add(admin_id)

    if USERS_FILE.exists():
        try:
            saved = json.loads(USERS_FILE.read_text(encoding="utf-8"))
            if isinstance(saved, list):
                users.update(str(x).strip() for x in saved if str(x).strip())
        except Exception as exc:
            logger.warning("Failed to read %s: %s", USERS_FILE, exc)

    return admin_id, users


PRIMARY_ADMIN_ID, allowed_users = parse_initial_state()


def save_users_unlocked() -> None:
    try:
        USERS_FILE.write_text(
            json.dumps(sorted(allowed_users), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
    except Exception as exc:
        logger.warning("Failed to save %s: %s", USERS_FILE, exc)


def is_from_grailhound(secret: str, raw_body: bytes, timestamp: str, signature: str) -> bool:
    if not secret or not timestamp or not signature:
        return False
    try:
        ts_int = int(timestamp)
    except ValueError:
        return False

    if abs(time.time() - ts_int) >= 300:
        return False

    expected = "sha256=" + hmac.new(
        secret.encode("utf-8"),
        timestamp.encode("utf-8") + b"." + raw_body,
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(expected, signature.strip())


def format_price(price_obj: dict | None) -> str:
    if not isinstance(price_obj, dict):
        return ""
    amount = price_obj.get("amount")
    currency = (price_obj.get("currency") or "").upper()
    if amount is None or not currency:
        return ""

    if currency in ZERO_DECIMAL_CURRENCIES:
        value = f"{int(amount):,}"
    elif currency in THREE_DECIMAL_CURRENCIES:
        value = f"{amount / 1000:,.3f}"
    else:
        value = f"{amount / 100:,.2f}"

    return f"{value} {currency}"


def build_telegram_message(payload: dict) -> str:
    title = html.escape(str(payload.get("title") or "Новое объявление"))
    marketplace = html.escape(str(payload.get("marketplace") or ""))
    tracker_name = html.escape(str((payload.get("tracker") or {}).get("name") or ""))
    rule_name = html.escape(str((payload.get("rule") or {}).get("name") or ""))
    price_str = html.escape(format_price(payload.get("price")))
    listing_url = payload.get("url") or ""
    web_url = payload.get("web_url") or ""

    lines = [f"🔥 <b>{title}</b>"]
    if price_str:
        lines.append(f"💰 <b>Цена:</b> {price_str}")
    if marketplace:
        lines.append(f"🛒 <b>Площадка:</b> {marketplace}")
    if tracker_name:
        lines.append(f"🔎 <b>Поиск:</b> {tracker_name}")
    if rule_name:
        lines.append(f"📌 <b>Правило:</b> {rule_name}")

    links = []
    if listing_url:
        links.append(f'<a href="{html.escape(listing_url, quote=True)}">Открыть объявление</a>')
    if web_url:
        links.append(f'<a href="{html.escape(web_url, quote=True)}">GrailHound</a>')
    if links:
        lines.append("")
        lines.append(" • ".join(links))

    return "\n".join(lines)


def send_to_chat(chat_id: str, text: str, photo_url: str | None = None) -> bool:
    if not TELEGRAM_BOT_TOKEN or not chat_id:
        return False

    base_url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}"

    if photo_url:
        try:
            resp = requests.post(
                f"{base_url}/sendPhoto",
                json={
                    "chat_id": chat_id,
                    "photo": photo_url,
                    "caption": text[:1024],
                    "parse_mode": "HTML",
                },
                timeout=8,
            )
            if resp.ok:
                return True
            logger.warning("sendPhoto to %s failed (%s): %s", chat_id, resp.status_code, resp.text)
        except requests.RequestException as exc:
            logger.warning("sendPhoto to %s error: %s", chat_id, exc)

    try:
        resp = requests.post(
            f"{base_url}/sendMessage",
            json={
                "chat_id": chat_id,
                "text": text,
                "parse_mode": "HTML",
                "disable_web_page_preview": False,
            },
            timeout=8,
        )
        if not resp.ok:
            logger.error("sendMessage to %s failed (%s): %s", chat_id, resp.status_code, resp.text)
            return False
        return True
    except requests.RequestException as exc:
        logger.error("sendMessage to %s error: %s", chat_id, exc)
        return False


def broadcast_listing(text: str, photo_url: str | None = None) -> bool:
    with state_lock:
        targets = list(allowed_users)

    if not targets:
        logger.error("No recipient chat IDs configured")
        return False

    any_sent = False
    for chat_id in targets:
        if send_to_chat(chat_id, text, photo_url):
            any_sent = True
    return any_sent


def handle_admin_command(chat_id: str, text: str) -> None:
    if chat_id != PRIMARY_ADMIN_ID:
        return

    parts = text.strip().split()
    if not parts:
        return

    cmd = parts[0].split("@")[0].lower()

    if cmd in ("/start", "/help", "/admin"):
        help_text = (
            "🛠 <b>Админ-панель</b>\n\n"
            "<code>/add ID</code> — добавить пользователя в рассылку\n"
            "<code>/remove ID</code> — удалить пользователя из рассылки\n"
            "<code>/list</code> — показать список всех получателей"
        )
        send_to_chat(chat_id, help_text)
        return

    if cmd == "/list":
        with state_lock:
            users_sorted = sorted(allowed_users)
        if not users_sorted:
            send_to_chat(chat_id, "Список получателей пуст.")
            return
        lines = ["📋 <b>Получатели уведомлений:</b>"]
        for uid in users_sorted:
            mark = " (админ)" if uid == PRIMARY_ADMIN_ID else ""
            lines.append(f"• <code>{html.escape(uid)}</code>{mark}")
        send_to_chat(chat_id, "\n".join(lines))
        return

    if cmd == "/add":
        if len(parts) < 2 or not parts[1].lstrip("-").isdigit():
            send_to_chat(chat_id, "Укажи числовой ID. Пример: <code>/add 123456789</code>")
            return
        target_id = parts[1]
        with state_lock:
            allowed_users.add(target_id)
            save_users_unlocked()
        send_to_chat(chat_id, f"✅ Пользователь <code>{html.escape(target_id)}</code> добавлен.")
        return

    if cmd == "/remove":
        if len(parts) < 2 or not parts[1].lstrip("-").isdigit():
            send_to_chat(chat_id, "Укажи числовой ID. Пример: <code>/remove 123456789</code>")
            return
        target_id = parts[1]
        if target_id == PRIMARY_ADMIN_ID:
            send_to_chat(chat_id, "Нельзя удалить главного админа.")
            return
        with state_lock:
            removed = target_id in allowed_users
            allowed_users.discard(target_id)
            save_users_unlocked()
        if removed:
            send_to_chat(chat_id, f"🗑 Пользователь <code>{html.escape(target_id)}</code> удалён.")
        else:
            send_to_chat(chat_id, f"ID <code>{html.escape(target_id)}</code> не найден в списке.")


def telegram_polling_loop() -> None:
    if not TELEGRAM_BOT_TOKEN or not PRIMARY_ADMIN_ID:
        logger.warning("Telegram polling disabled: missing TELEGRAM_BOT_TOKEN or admin chat ID")
        return

    base_url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}"
    try:
        requests.post(f"{base_url}/deleteWebhook", json={"drop_pending_updates": False}, timeout=8)
    except requests.RequestException as exc:
        logger.warning("deleteWebhook failed: %s", exc)

    offset = 0
    logger.info("Telegram admin polling started (admin=%s)", PRIMARY_ADMIN_ID)
    while True:
        try:
            resp = requests.get(
                f"{base_url}/getUpdates",
                params={"offset": offset, "timeout": 25},
                timeout=35,
            )
            if not resp.ok:
                logger.warning("getUpdates error (%s): %s", resp.status_code, resp.text)
                time.sleep(5)
                continue

            data = resp.json()
            for update in data.get("result", []):
                offset = update["update_id"] + 1
                msg = update.get("message") or {}
                text = msg.get("text")
                chat_id = str((msg.get("chat") or {}).get("id") or "")
                if text and chat_id:
                    handle_admin_command(chat_id, text)
        except Exception as exc:
            logger.warning("Polling loop error: %s", exc)
            time.sleep(5)


@app.get("/")
@app.get("/health")
def health():
    with state_lock:
        recipients_count = len(allowed_users)
    return jsonify({
        "status": "ok",
        "telegram_configured": bool(TELEGRAM_BOT_TOKEN and PRIMARY_ADMIN_ID),
        "signing_key_configured": bool(GRAILHOUND_SIGNING_KEY),
        "recipients_count": recipients_count,
    }), 200


@app.post("/webhook")
def webhook():
    raw_body = request.get_data()
    timestamp = request.headers.get("X-GrailHound-Timestamp", "")
    signature = request.headers.get("X-GrailHound-Signature", "")

    if not is_from_grailhound(GRAILHOUND_SIGNING_KEY, raw_body, timestamp, signature):
        logger.warning("Unauthorized webhook request (timestamp=%r)", timestamp)
        return jsonify({"error": "Invalid signature"}), 401

    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "Invalid JSON"}), 400

    notif_uuid = str(payload.get("notification_uuid") or "")
    rule_uuid = str((payload.get("rule") or {}).get("uuid") or "")
    dedup_key = (notif_uuid, rule_uuid)

    with state_lock:
        if notif_uuid and dedup_key in seen_notifications:
            logger.info("Duplicate webhook ignored: %s", dedup_key)
            return jsonify({"status": "duplicate"}), 200

    message = build_telegram_message(payload)
    sent = broadcast_listing(message, payload.get("thumbnail_url"))
    if not sent:
        return jsonify({"error": "Failed to deliver to Telegram"}), 502

    if notif_uuid:
        with state_lock:
            seen_notifications[dedup_key] = None
            if len(seen_notifications) > MAX_SEEN_IDS:
                seen_notifications.popitem(last=False)

    return jsonify({"status": "ok"}), 200


if __name__ == "__main__":
    polling_thread = threading.Thread(target=telegram_polling_loop, daemon=True)
    polling_thread.start()
    port = int(os.environ.get("PORT", "8080"))
    app.run(host="0.0.0.0", port=port)
