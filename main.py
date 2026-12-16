import hashlib
import hmac
import html
import json
import logging
import os
import re
import threading
import time
from collections import OrderedDict
from datetime import datetime, timezone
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

DATA_DIR = Path("data")
STATE_FILE = DATA_DIR / "bot_state.json"

ZERO_DECIMAL_CURRENCIES = {
    "BIF", "CLP", "DJF", "GNF", "ISK", "JPY", "KMF", "KRW",
    "PYG", "RWF", "UGX", "VND", "VUV", "XAF", "XOF", "XPF",
}
THREE_DECIMAL_CURRENCIES = {"BHD", "IQD", "JOD", "KWD", "LYD", "OMR", "TND"}

KNOWN_BRANDS = [
    "True Religion",
    "Robin Jeans",
    "Robin's Jean",
    "Affliction",
    "Sematary",
    "Salem",
]

SIZE_PATTERNS = [
    re.compile(r"\b(?:size|sz|р-р|размер)[:\s#-]*([A-Z0-9]{1,5}(?:[./-][A-Z0-9]{1,4})?)\b", re.IGNORECASE),
    re.compile(r"\b(W\d{2}\s*[xX×/]?\s*L\d{2})\b", re.IGNORECASE),
    re.compile(r"\b(\d{2}\s*[xX×]\s*\d{2})\b"),
    re.compile(r"\b((?:US|UK|EU)\s*\d{1,2}(?:[.,]\d)?)\b", re.IGNORECASE),
    re.compile(r"\b(XXXL|XXL|XXS|XL|XS|S|M|L)\b"),
]

MAX_SEEN_IDS = 1000
seen_notifications: OrderedDict[tuple[str, str], None] = OrderedDict()
state_lock = threading.Lock()
rates_cache = {"updated_at": 0.0, "rates": {}}


def today_str() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def load_initial_state() -> dict:
    env_ids = [item.strip() for item in TELEGRAM_CHAT_ID.split(",") if item.strip()]
    admin_id = ADMIN_CHAT_ID or (env_ids[0] if env_ids else "")
    users = set(env_ids)
    if admin_id:
        users.add(admin_id)

    ban_words: list[str] = []
    stats = {
        "total_sent": 0,
        "today_date": today_str(),
        "today_sent": 0,
        "filtered_banwords": 0,
    }

    if STATE_FILE.exists():
        try:
            saved = json.loads(STATE_FILE.read_text(encoding="utf-8"))
            if isinstance(saved, dict):
                for uid in saved.get("allowed_users", []):
                    uid_str = str(uid).strip()
                    if uid_str:
                        users.add(uid_str)
                for bw in saved.get("ban_words", []):
                    bw_str = str(bw).strip().lower()
                    if bw_str and bw_str not in ban_words:
                        ban_words.append(bw_str)
                saved_stats = saved.get("stats")
                if isinstance(saved_stats, dict):
                    stats["total_sent"] = int(saved_stats.get("total_sent", 0))
                    stats["filtered_banwords"] = int(saved_stats.get("filtered_banwords", 0))
                    if saved_stats.get("today_date") == today_str():
                        stats["today_sent"] = int(saved_stats.get("today_sent", 0))
        except Exception as exc:
            logger.warning("Failed to read %s: %s", STATE_FILE, exc)

    return {
        "admin_id": admin_id,
        "allowed_users": users,
        "ban_words": ban_words,
        "stats": stats,
    }


STATE = load_initial_state()
PRIMARY_ADMIN_ID: str = STATE["admin_id"]
allowed_users: set[str] = STATE["allowed_users"]
ban_words: list[str] = STATE["ban_words"]
stats: dict = STATE["stats"]


def save_state_unlocked() -> None:
    try:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        payload = {
            "allowed_users": sorted(allowed_users),
            "ban_words": ban_words,
            "stats": stats,
        }
        STATE_FILE.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
    except Exception as exc:
        logger.warning("Failed to save %s: %s", STATE_FILE, exc)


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


def get_rub_rates() -> dict[str, float]:
    now = time.time()
    if rates_cache["rates"] and (now - rates_cache["updated_at"] < 21600):
        return rates_cache["rates"]
    try:
        resp = requests.get("https://open.er-api.com/v6/latest/RUB", timeout=3)
        if resp.ok:
            data = resp.json()
            rates = data.get("rates")
            if isinstance(rates, dict) and rates:
                rates_cache["rates"] = rates
                rates_cache["updated_at"] = now
    except Exception as exc:
        logger.warning("Failed to fetch RUB rates: %s", exc)
    return rates_cache["rates"]


def format_price(price_obj: dict | None) -> str:
    if not isinstance(price_obj, dict):
        return ""
    amount = price_obj.get("amount")
    currency = (price_obj.get("currency") or "").upper()
    if amount is None or not currency:
        return ""

    if currency in ZERO_DECIMAL_CURRENCIES:
        major_amount = float(int(amount))
        value = f"{int(amount):,}"
    elif currency in THREE_DECIMAL_CURRENCIES:
        major_amount = amount / 1000.0
        value = f"{major_amount:,.3f}"
    else:
        major_amount = amount / 100.0
        value = f"{major_amount:,.2f}"

    if currency == "RUB":
        return f"{int(round(major_amount)):,} ₽".replace(",", " ")

    base = f"{value} {currency}"
    rates = get_rub_rates()
    rate = rates.get(currency)
    if isinstance(rate, (int, float)) and rate > 0:
        rub_value = int(round(major_amount / rate))
        rub_str = f"{rub_value:,}".replace(",", " ")
        return f"{base} (~{rub_str} ₽)"
    return base


def extract_size(title: str) -> str:
    for pattern in SIZE_PATTERNS:
        match = pattern.search(title)
        if match:
            return match.group(1).upper().strip()
    return ""


def detect_brand(title: str, tracker_name: str) -> str:
    if tracker_name:
        return tracker_name
    title_lower = title.lower()
    for brand in KNOWN_BRANDS:
        if brand.lower() in title_lower:
            return brand
    return ""


def build_listing_card(payload: dict) -> tuple[str, dict | None]:
    raw_title = str(payload.get("title") or "Новое объявление")
    title = html.escape(raw_title)
    marketplace = html.escape(str(payload.get("marketplace") or "Не указана"))
    tracker_name = str((payload.get("tracker") or {}).get("name") or "")
    brand = html.escape(detect_brand(raw_title, tracker_name) or "Не указан")
    size = html.escape(extract_size(raw_title) or "в объявлении")
    price_str = html.escape(format_price(payload.get("price")) or "Уточнить по ссылке")

    lines = [
        f"💰 <b>{price_str}</b> — <b>{title}</b>",
        "",
        f"🏷 <b>Бренд:</b> {brand}",
        f"📏 <b>Размер:</b> {size}",
        f"🛒 <b>Площадка:</b> {marketplace}",
    ]

    buttons = []
    listing_url = payload.get("url") or ""
    web_url = payload.get("web_url") or ""
    if listing_url:
        buttons.append({"text": "🛒 Открыть объявление", "url": listing_url})
    if web_url:
        buttons.append({"text": "🔎 GrailHound", "url": web_url})

    reply_markup = {"inline_keyboard": [buttons]} if buttons else None
    return "\n".join(lines), reply_markup


def tg_request(method: str, body: dict) -> tuple[bool, str]:
    if not TELEGRAM_BOT_TOKEN:
        return False, "missing token"
    url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/{method}"
    try:
        resp = requests.post(url, json=body, timeout=8)
        if resp.ok:
            return True, ""
        return False, f"{resp.status_code}: {resp.text}"
    except requests.RequestException as exc:
        return False, str(exc)


def send_to_chat(
    chat_id: str,
    text: str,
    photo_url: str | None = None,
    reply_markup: dict | None = None,
) -> tuple[bool, str]:
    if not chat_id:
        return False, "empty chat_id"

    if photo_url:
        body: dict = {
            "chat_id": chat_id,
            "photo": photo_url,
            "caption": text[:1024],
            "parse_mode": "HTML",
        }
        if reply_markup:
            body["reply_markup"] = reply_markup
        ok, err = tg_request("sendPhoto", body)
        if ok:
            return True, ""
        logger.warning("sendPhoto to %s failed (%s); falling back to sendMessage", chat_id, err)

    body = {
        "chat_id": chat_id,
        "text": text,
        "parse_mode": "HTML",
        "disable_web_page_preview": False,
    }
    if reply_markup:
        body["reply_markup"] = reply_markup
    ok, err = tg_request("sendMessage", body)
    if not ok:
        logger.error("sendMessage to %s failed (%s)", chat_id, err)
    return ok, err


def broadcast_listing(
    text: str,
    photo_url: str | None = None,
    reply_markup: dict | None = None,
) -> dict[str, str]:
    with state_lock:
        targets = list(allowed_users)

    results: dict[str, str] = {}
    for chat_id in targets:
        ok, err = send_to_chat(chat_id, text, photo_url, reply_markup)
        results[chat_id] = "ok" if ok else err
    return results


def admin_keyboard() -> dict:
    return {
        "inline_keyboard": [
            [
                {"text": "📋 Список людей", "callback_data": "admin:list"},
                {"text": "🧪 Тест рассылки", "callback_data": "admin:test"},
            ],
            [
                {"text": "🚫 Стоп-слова", "callback_data": "admin:banwords"},
                {"text": "📊 Статистика", "callback_data": "admin:stats"},
            ],
            [
                {"text": "➕ Как добавить / удалить", "callback_data": "admin:help_users"},
            ],
        ]
    }


def send_admin_panel(chat_id: str) -> None:
    with state_lock:
        users_count = len(allowed_users)
        bw_count = len(ban_words)
    text = (
        "🛠 <b>Админ-панель GrailHound</b>\n\n"
        f"👥 Получателей в списке: <b>{users_count}</b>\n"
        f"🚫 Стоп-слов: <b>{bw_count}</b>\n\n"
        "Выбери действие кнопками ниже или используй команды:\n"
        "<code>/add ID</code> • <code>/remove ID</code> • <code>/test</code>"
    )
    send_to_chat(chat_id, text, reply_markup=admin_keyboard())


def format_users_list() -> str:
    with state_lock:
        users_sorted = sorted(allowed_users)
    if not users_sorted:
        return "Список получателей пуст."
    lines = ["📋 <b>Получатели уведомлений:</b>"]
    for uid in users_sorted:
        mark = " (админ)" if uid == PRIMARY_ADMIN_ID else ""
        lines.append(f"• <code>{html.escape(uid)}</code>{mark}")
    lines.append("\n<i>Чтобы человек получал вещи, он должен 1 раз нажать Start в этом боте.</i>")
    return "\n".join(lines)


def format_stats_text() -> str:
    with state_lock:
        today = today_str()
        today_count = stats["today_sent"] if stats.get("today_date") == today else 0
        total = stats.get("total_sent", 0)
        filtered = stats.get("filtered_banwords", 0)
        users_count = len(allowed_users)
    return (
        "📊 <b>Статистика бота</b>\n\n"
        f"• Отправлено сегодня: <b>{today_count}</b>\n"
        f"• Отправлено всего: <b>{total}</b>\n"
        f"• Отсеяно стоп-словами: <b>{filtered}</b>\n"
        f"• Людей в рассылке: <b>{users_count}</b>"
    )


def format_banwords_text() -> str:
    with state_lock:
        words = list(ban_words)
    if not words:
        items = "Пока нет ни одного стоп-слова."
    else:
        items = ", ".join(f"<code>{html.escape(w)}</code>" for w in words)
    return (
        "🚫 <b>Стоп-слова</b>\n\n"
        f"Текущие: {items}\n\n"
        "Добавить: <code>/banword add replica</code>\n"
        "Удалить: <code>/banword del replica</code>"
    )


def run_test_broadcast(admin_chat_id: str) -> None:
    sample_payload = {
        "title": "True Religion Ricky Super T Jeans Size 32",
        "price": {"amount": 12500, "currency": "USD"},
        "marketplace": "eBay",
        "tracker": {"name": "True Religion"},
        "url": "https://www.ebay.com",
        "web_url": "https://web.grailhound.app",
    }
    text, markup = build_listing_card(sample_payload)
    results = broadcast_listing(text, reply_markup=markup)

    ok_ids = [uid for uid, res in results.items() if res == "ok"]
    fail_lines = [
        f"• <code>{html.escape(uid)}</code> — не доставлено (возможно, не нажал Start)"
        for uid, res in results.items()
        if res != "ok"
    ]

    report = [
        "🧪 <b>Итоги теста рассылки:</b>",
        f"✅ Доставлено: <b>{len(ok_ids)}</b> из <b>{len(results)}</b>",
    ]
    if fail_lines:
        report.append("")
        report.extend(fail_lines)
    send_to_chat(admin_chat_id, "\n".join(report))


def handle_message(chat_id: str, text: str) -> None:
    parts = text.strip().split()
    if not parts:
        return
    cmd = parts[0].split("@")[0].lower()

    if chat_id != PRIMARY_ADMIN_ID:
        with state_lock:
            is_allowed = chat_id in allowed_users
        if is_allowed and cmd == "/start":
            send_to_chat(chat_id, "✅ Доступ открыт. Новые лоты будут приходить сюда.")
        return

    if cmd == "/admin":
        send_admin_panel(chat_id)
        return

    if cmd in ("/start", "/help"):
        send_to_chat(
            chat_id,
            "✅ Ты главный админ. Чтобы открыть панель управления, нажми /admin",
        )
        return

    if cmd == "/list":
        send_to_chat(chat_id, format_users_list())
        return

    if cmd == "/stats":
        send_to_chat(chat_id, format_stats_text())
        return

    if cmd == "/test":
        run_test_broadcast(chat_id)
        return

    if cmd == "/add":
        if len(parts) < 2 or not parts[1].lstrip("-").isdigit():
            send_to_chat(chat_id, "Укажи числовой ID. Пример: <code>/add 123456789</code>")
            return
        target_id = parts[1]
        with state_lock:
            allowed_users.add(target_id)
            save_state_unlocked()
        send_to_chat(
            chat_id,
            f"✅ Пользователь <code>{html.escape(target_id)}</code> добавлен.\n"
            "Напомни ему открыть бота и нажать <b>Start</b>.",
        )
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
            save_state_unlocked()
        if removed:
            send_to_chat(chat_id, f"🗑 Пользователь <code>{html.escape(target_id)}</code> удалён.")
        else:
            send_to_chat(chat_id, f"ID <code>{html.escape(target_id)}</code> не найден в списке.")
        return

    if cmd == "/banword":
        if len(parts) < 2:
            send_to_chat(chat_id, format_banwords_text())
            return
        action = parts[1].lower()
        word = " ".join(parts[2:]).strip().lower()
        if action == "add" and word:
            with state_lock:
                if word not in ban_words:
                    ban_words.append(word)
                    save_state_unlocked()
            send_to_chat(chat_id, f"🚫 Стоп-слово <code>{html.escape(word)}</code> добавлено.")
            return
        if action in ("del", "remove") and word:
            with state_lock:
                if word in ban_words:
                    ban_words.remove(word)
                    save_state_unlocked()
                    msg = f"🗑 Стоп-слово <code>{html.escape(word)}</code> удалено."
                else:
                    msg = f"Стоп-слово <code>{html.escape(word)}</code> не найдено."
            send_to_chat(chat_id, msg)
            return
        send_to_chat(chat_id, format_banwords_text())


def handle_callback(callback_query: dict) -> None:
    cq_id = callback_query.get("id")
    msg = callback_query.get("message") or {}
    chat_id = str((msg.get("chat") or {}).get("id") or "")
    data = str(callback_query.get("data") or "")

    if cq_id:
        tg_request("answerCallbackQuery", {"callback_query_id": cq_id})

    if chat_id != PRIMARY_ADMIN_ID:
        return

    if data == "admin:list":
        send_to_chat(chat_id, format_users_list())
    elif data == "admin:test":
        run_test_broadcast(chat_id)
    elif data == "admin:stats":
        send_to_chat(chat_id, format_stats_text())
    elif data == "admin:banwords":
        send_to_chat(chat_id, format_banwords_text())
    elif data == "admin:help_users":
        send_to_chat(
            chat_id,
            "➕ <b>Добавить человека:</b>\n<code>/add 123456789</code>\n\n"
            "➖ <b>Удалить человека:</b>\n<code>/remove 123456789</code>\n\n"
            "<i>ID человек может узнать через бота @userinfobot, а потом обязательно нажать Start в нашем боте.</i>",
        )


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
                if "callback_query" in update:
                    handle_callback(update["callback_query"])
                    continue
                msg = update.get("message") or {}
                text = msg.get("text")
                chat_id = str((msg.get("chat") or {}).get("id") or "")
                if text and chat_id:
                    handle_message(chat_id, text)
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

        searchable = f"{payload.get('title') or ''} {payload.get('body') or ''}".lower()
        if any(bw in searchable for bw in ban_words):
            stats["filtered_banwords"] = stats.get("filtered_banwords", 0) + 1
            save_state_unlocked()
            logger.info("Filtered by ban word: %s", payload.get("title"))
            return jsonify({"status": "filtered"}), 200

    text, markup = build_listing_card(payload)
    results = broadcast_listing(text, payload.get("thumbnail_url"), markup)
    if not any(res == "ok" for res in results.values()):
        return jsonify({"error": "Failed to deliver to Telegram"}), 502

    with state_lock:
        if notif_uuid:
            seen_notifications[dedup_key] = None
            if len(seen_notifications) > MAX_SEEN_IDS:
                seen_notifications.popitem(last=False)
        today = today_str()
        if stats.get("today_date") != today:
            stats["today_date"] = today
            stats["today_sent"] = 0
        stats["today_sent"] += 1
        stats["total_sent"] = stats.get("total_sent", 0) + 1
        save_state_unlocked()

    return jsonify({"status": "ok"}), 200


if __name__ == "__main__":
    polling_thread = threading.Thread(target=telegram_polling_loop, daemon=True)
    polling_thread.start()
    port = int(os.environ.get("PORT", "8080"))
    app.run(host="0.0.0.0", port=port)
