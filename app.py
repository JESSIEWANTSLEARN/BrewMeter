import csv
import io
import os
import random
import re
import secrets
import sqlite3
import string
from datetime import timedelta

import qrcode
import qrcode.image.svg
from flask import (
    Flask,
    Response,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.utils import secure_filename

from database import (
    detect_device_label,
    get_db,
    get_settings,
    init_db,
    parse_iso,
    resolve_mac_from_arp,
    utc_now,
    utc_now_iso,
)

app = Flask(__name__)
app.secret_key = os.environ.get("BREWMETER_SECRET", secrets.token_hex(24))
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024  # 5 MB max QR upload

UPLOAD_FOLDER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static", "uploads")
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "webp", "svg"}

init_db()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def get_client_ip(conn=None):
    """Returns real client IP. Allows X-Simulated-IP header ONLY in simulation_mode."""
    settings = get_settings(conn)
    if settings.get("simulation_mode") == "1":
        sim_ip = request.headers.get("X-Simulated-IP") or request.args.get("sim_ip")
        if sim_ip:
            return sim_ip.strip()
    return request.remote_addr or "127.0.0.1"


def generate_voucher_code(conn):
    """Generates a unique 6-char code in format BM-XXXX (digits for fast mobile typing)."""
    for _ in range(50):
        digits = "".join(random.choices(string.digits, k=4))
        code = f"BM-{digits}"
        exists = conn.execute("SELECT 1 FROM vouchers WHERE code = ?", (code,)).fetchone()
        if not exists:
            return code
    suffix = "".join(random.choices(string.ascii_uppercase + string.digits, k=4))
    return f"BM-{suffix}"


def make_qr_svg(data_url):
    """Generates an offline, crisp inline SVG QR code."""
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=8,
        border=2,
    )
    qr.add_data(data_url)
    qr.make(fit=True)
    img = qr.make_image(image_factory=qrcode.image.svg.SvgPathImage)
    buf = io.BytesIO()
    img.save(buf)
    return buf.getvalue().decode("utf-8")


def apply_extension_time(conn, voucher_id, bonus_minutes):
    """
    Rule 4 - Rollover vs. Fresh-Start Extension Math:
    - If guest orders BEFORE 00:00 (expires_at > NOW()):
        new_expires_at = current_expires_at + bonus_minutes
    - If guest orders AFTER 00:00 (expires_at <= NOW()):
        new_expires_at = NOW() + bonus_minutes
    """
    now = utc_now()
    row = conn.execute("SELECT expires_at, status FROM vouchers WHERE id = ?", (voucher_id,)).fetchone()
    if not row:
        return None
    current_exp = parse_iso(row["expires_at"])
    if current_exp and current_exp > now and row["status"] == "active":
        new_exp = current_exp + timedelta(minutes=float(bonus_minutes))
    else:
        new_exp = now + timedelta(minutes=float(bonus_minutes))
    new_exp_iso = new_exp.strftime("%Y-%m-%dT%H:%M:%SZ")
    conn.execute(
        "UPDATE vouchers SET expires_at = ?, status = 'active' WHERE id = ?",
        (new_exp_iso, voucher_id),
    )
    return new_exp_iso


def get_active_device_voucher(conn, client_ip):
    """Returns the most recent voucher bound to this client IP (non-staff)."""
    return conn.execute(
        """
        SELECT v.*, d.id AS device_session_id, d.ip_address, d.mac_address, d.device_label
        FROM device_sessions d
        JOIN vouchers v ON v.id = d.voucher_id
        WHERE d.ip_address = ? AND d.is_staff = 0
        ORDER BY d.id DESC
        LIMIT 1
        """,
        (client_ip,),
    ).fetchone()


def is_ip_authorized(conn, client_ip):
    """Used by captive portal probe routes to check if IP has internet access."""
    staff = conn.execute(
        "SELECT 1 FROM device_sessions WHERE ip_address = ? AND is_staff = 1 LIMIT 1",
        (client_ip,),
    ).fetchone()
    if staff:
        return True
    v = get_active_device_voucher(conn, client_ip)
    if v and v["status"] == "active" and v["expires_at"]:
        exp = parse_iso(v["expires_at"])
        if exp and exp > utc_now():
            return True
    return False


def whitelist_staff_device(conn, client_ip, user_agent, label_prefix="Cashier Terminal"):
    mac = resolve_mac_from_arp(client_ip)
    now_iso = utc_now_iso()
    existing = conn.execute(
        "SELECT id FROM device_sessions WHERE ip_address = ? AND is_staff = 1",
        (client_ip,),
    ).fetchone()
    if existing:
        conn.execute(
            "UPDATE device_sessions SET mac_address = ?, last_seen_at = ? WHERE id = ?",
            (mac, now_iso, existing["id"]),
        )
    else:
        label = f"{label_prefix} ({detect_device_label(user_agent)})"
        conn.execute(
            """
            INSERT INTO device_sessions (voucher_id, ip_address, mac_address, device_label, is_staff, last_seen_at)
            VALUES (NULL, ?, ?, ?, 1, ?)
            """,
            (client_ip, mac, label, now_iso),
        )


def claim_voucher_for_device(conn, raw_code, client_ip, user_agent):
    """
    Core Rule 2 (2-Device Slot Lock) & Voucher Activation.
    Returns (success: bool, message: str, voucher_id: int|None)
    """
    code = (raw_code or "").strip().upper()
    if not code:
        return False, "Please enter a valid 6-character receipt code (e.g. BM-4829).", None
    if not code.startswith("BM-") and len(code) == 4:
        code = f"BM-{code}"

    voucher = conn.execute("SELECT * FROM vouchers WHERE code = ?", (code,)).fetchone()
    if not voucher:
        return False, f"Receipt code '{code}' was not found. Please check your counter pass.", None

    if voucher["status"] == "revoked":
        return False, "This voucher has been revoked by café staff.", None

    if voucher["status"] == "merged":
        return False, "This receipt code was already used as a Top-Up code.", None

    now = utc_now()
    now_iso = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    mac = resolve_mac_from_arp(client_ip)
    label = detect_device_label(user_agent)

    # Check if this device (IP or real MAC) is ALREADY bound to this voucher
    existing_devices = conn.execute(
        "SELECT * FROM device_sessions WHERE voucher_id = ? AND is_staff = 0",
        (voucher["id"],),
    ).fetchall()

    for dev in existing_devices:
        same_ip = dev["ip_address"] == client_ip
        same_mac = (
            mac
            and not mac.startswith("LOCAL-")
            and not mac.startswith("IP-")
            and dev["mac_address"] == mac
        )
        if same_ip or same_mac:
            conn.execute(
                "UPDATE device_sessions SET ip_address = ?, last_seen_at = ? WHERE id = ?",
                (client_ip, now_iso, dev["id"]),
            )
            conn.commit()
            return True, "Welcome back! Your device is already linked to this pass.", voucher["id"]

    # Enforce strict 2-Device Limit
    if len(existing_devices) >= voucher["max_devices"]:
        return False, "2-Device Limit Reached for This Receipt.", None

    # Activate timer if first claim
    if voucher["status"] == "unused" or not voucher["claimed_at"]:
        expires_at = (now + timedelta(minutes=float(voucher["duration_minutes"]))).strftime("%Y-%m-%dT%H:%M:%SZ")
        conn.execute(
            "UPDATE vouchers SET status = 'active', claimed_at = ?, expires_at = ? WHERE id = ?",
            (now_iso, expires_at, voucher["id"]),
        )

    # Remove any older non-staff session bindings for this IP so it cleanly switches to the new voucher
    conn.execute("DELETE FROM device_sessions WHERE ip_address = ? AND is_staff = 0", (client_ip,))

    conn.execute(
        """
        INSERT INTO device_sessions (voucher_id, ip_address, mac_address, device_label, is_staff, last_seen_at)
        VALUES (?, ?, ?, ?, 0, ?)
        """,
        (voucher["id"], client_ip, mac, label, now_iso),
    )
    conn.commit()
    slot_num = len(existing_devices) + 1
    return True, f"Connected! Device {slot_num} of {voucher['max_devices']} authorized.", voucher["id"]


# ---------------------------------------------------------------------------
# Captive Portal Detection Probes (Android / iOS / Windows)
# ---------------------------------------------------------------------------

@app.route("/generate_204")
@app.route("/gen_204")
@app.route("/hotspot-detect.html")
@app.route("/ncsi.txt")
@app.route("/connecttest.txt")
def captive_portal_probe():
    conn = get_db()
    client_ip = get_client_ip(conn)
    authorized = is_ip_authorized(conn, client_ip)
    settings = get_settings(conn)
    conn.close()
    if authorized:
        if request.path in ("/generate_204", "/gen_204"):
            return ("", 204)
        return ("Success", 200)
    portal_host = settings.get("portal_host", "192.168.137.1:3000")
    return redirect(f"http://{portal_host}/portal", code=302)


# ---------------------------------------------------------------------------
# 1. Guest Portal (/ , /portal , /claim)
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    conn = get_db()
    client_ip = get_client_ip(conn)
    v = get_active_device_voucher(conn, client_ip)
    conn.close()
    if v:
        return redirect(url_for("guest_session"))
    return redirect(url_for("guest_portal"))


@app.route("/portal", methods=["GET"])
def guest_portal():
    conn = get_db()
    settings = get_settings(conn)
    client_ip = get_client_ip(conn)
    error = request.args.get("error", "")
    prefill = request.args.get("code", "")
    conn.close()
    return render_template(
        "portal.html",
        settings=settings,
        client_ip=client_ip,
        error=error,
        prefill=prefill,
    )


@app.route("/claim", methods=["GET", "POST"])
def claim_pass():
    conn = get_db()
    client_ip = get_client_ip(conn)
    code = request.values.get("code", "").strip()
    ok, msg, voucher_id = claim_voucher_for_device(conn, code, client_ip, request.headers.get("User-Agent", ""))
    conn.close()

    if request.is_json or request.headers.get("X-Requested-With") == "XMLHttpRequest":
        status_code = 200 if ok else 400
        return jsonify({"ok": ok, "message": msg, "voucher_id": voucher_id}), status_code

    if ok:
        return redirect(url_for("guest_session"))
    return redirect(url_for("guest_portal", error=msg, code=code))


# ---------------------------------------------------------------------------
# 2. Live Timer & Menu (/session)
# ---------------------------------------------------------------------------

@app.route("/session")
def guest_session():
    conn = get_db()
    client_ip = get_client_ip(conn)
    settings = get_settings(conn)
    v = get_active_device_voucher(conn, client_ip)
    conn.close()
    if not v:
        return redirect(url_for("guest_portal"))
    return render_template("session.html", settings=settings, client_ip=client_ip, voucher_code=v["code"])


@app.route("/api/session/status")
def api_session_status():
    conn = get_db()
    client_ip = get_client_ip(conn)
    settings = get_settings(conn)
    v = get_active_device_voucher(conn, client_ip)
    if not v:
        conn.close()
        return jsonify({"ok": False, "error": "No active session"}), 404

    now = utc_now()
    # Update last_seen_at
    conn.execute("UPDATE device_sessions SET last_seen_at = ? WHERE id = ?", (utc_now_iso(), v["device_session_id"]))
    conn.commit()

    exp = parse_iso(v["expires_at"])
    remaining_seconds = max(0, int((exp - now).total_seconds())) if exp and v["status"] == "active" else 0

    if remaining_seconds == 0 and v["status"] == "active":
        conn.execute("UPDATE vouchers SET status = 'expired' WHERE id = ?", (v["id"],))
        conn.commit()
        voucher_status = "expired"
    else:
        voucher_status = v["status"]

    devices = [
        dict(r)
        for r in conn.execute(
            "SELECT id, ip_address, mac_address, device_label, last_seen_at FROM device_sessions WHERE voucher_id = ? AND is_staff = 0",
            (v["id"],),
        ).fetchall()
    ]

    menu = [
        dict(r)
        for r in conn.execute(
            "SELECT id, name, category, price_php, bonus_minutes FROM menu_items WHERE is_available = 1 ORDER BY category, price_php"
        ).fetchall()
    ]

    orders = [
        dict(r)
        for r in conn.execute(
            """
            SELECT id, table_number, items_summary, total_php, bonus_minutes, payment_method, gcash_ref_no, status, created_at, approved_at
            FROM extension_orders
            WHERE voucher_id = ?
            ORDER BY id DESC
            LIMIT 5
            """,
            (v["id"],),
        ).fetchall()
    ]

    conn.close()
    return jsonify(
        {
            "ok": True,
            "voucher": {
                "id": v["id"],
                "code": v["code"],
                "tier_name": v["tier_name"],
                "status": voucher_status,
                "expires_at": v["expires_at"],
                "remaining_seconds": remaining_seconds,
                "max_devices": v["max_devices"],
            },
            "devices": devices,
            "menu": menu,
            "orders": orders,
            "cafe": {
                "name": settings.get("cafe_name", "BrewMeter Study Café"),
                "gcash_number": settings.get("gcash_number", ""),
                "gcash_account_name": settings.get("gcash_account_name", ""),
                "gcash_qr_path": settings.get("gcash_qr_path", "/static/default_gcash_qr.svg"),
            },
        }
    )


@app.route("/api/session/order", methods=["POST"])
def api_session_order():
    data = request.get_json(silent=True) or {}
    conn = get_db()
    client_ip = get_client_ip(conn)
    v = get_active_device_voucher(conn, client_ip)
    if not v:
        conn.close()
        return jsonify({"ok": False, "error": "No active voucher session found."}), 404

    table_number = str(data.get("table_number", "")).strip()
    payment_method = str(data.get("payment_method", "")).strip()
    gcash_ref_no = str(data.get("gcash_ref_no", "")).strip()
    items = data.get("items", [])

    if not table_number:
        conn.close()
        return jsonify({"ok": False, "error": "Please enter your Table Number."}), 400
    if payment_method not in ("Cash", "GCash"):
        conn.close()
        return jsonify({"ok": False, "error": "Payment method must be Cash or GCash."}), 400
    if not items or not isinstance(items, list):
        conn.close()
        return jsonify({"ok": False, "error": "Please select at least one drink or snack."}), 400

    if payment_method == "GCash":
        clean_ref = re.sub(r"\s+", "", gcash_ref_no)
        if not re.fullmatch(r"\d{13}", clean_ref):
            conn.close()
            return jsonify({"ok": False, "error": "Please enter a valid 13-digit GCash Reference Number."}), 400
        gcash_ref_val = clean_ref
    else:
        gcash_ref_val = None

    total_php = 0.0
    total_bonus = 0
    summary_parts = []
    for entry in items:
        item_id = entry.get("id")
        qty = int(entry.get("qty", 1))
        if qty <= 0:
            continue
        row = conn.execute(
            "SELECT name, price_php, bonus_minutes FROM menu_items WHERE id = ? AND is_available = 1",
            (item_id,),
        ).fetchone()
        if not row:
            conn.close()
            return jsonify({"ok": False, "error": "One or more selected menu items are unavailable."}), 400
        total_php += float(row["price_php"]) * qty
        total_bonus += int(row["bonus_minutes"]) * qty
        summary_parts.append(f"{qty}x {row['name']}")

    if not summary_parts:
        conn.close()
        return jsonify({"ok": False, "error": "Your order cart is empty."}), 400

    items_summary = ", ".join(summary_parts)
    try:
        cur = conn.execute(
            """
            INSERT INTO extension_orders
            (voucher_id, table_number, items_summary, total_php, bonus_minutes, payment_method, gcash_ref_no, status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?)
            """,
            (v["id"], table_number, items_summary, total_php, total_bonus, payment_method, gcash_ref_val, utc_now_iso()),
        )
        conn.commit()
        order_id = cur.lastrowid
    except sqlite3.IntegrityError:
        conn.close()
        return jsonify(
            {
                "ok": False,
                "error": "Duplicate GCash Reference Number detected. This reference number has already been submitted.",
            }
        ), 409

    conn.close()
    return jsonify(
        {
            "ok": True,
            "order_id": order_id,
            "message": "Order sent to cashier! Your Wi-Fi will extend automatically once approved.",
        }
    )


@app.route("/api/session/topup", methods=["POST"])
def api_session_topup():
    """Flow D: Walk-Up Counter Re-Buy ('Top-Up Code') merges new voucher hours into active 2-device session."""
    data = request.get_json(silent=True) or {}
    raw_code = str(data.get("code", "")).strip().upper()
    if not raw_code.startswith("BM-") and len(raw_code) == 4:
        raw_code = f"BM-{raw_code}"

    conn = get_db()
    client_ip = get_client_ip(conn)
    active_v = get_active_device_voucher(conn, client_ip)
    if not active_v:
        conn.close()
        return jsonify({"ok": False, "error": "No active session to top up."}), 404

    topup_v = conn.execute("SELECT * FROM vouchers WHERE code = ?", (raw_code,)).fetchone()
    if not topup_v:
        conn.close()
        return jsonify({"ok": False, "error": f"Top-Up code '{raw_code}' not found."}), 404
    if topup_v["id"] == active_v["id"]:
        conn.close()
        return jsonify({"ok": False, "error": "You are already using this receipt code."}), 400
    if topup_v["status"] != "unused":
        conn.close()
        return jsonify({"ok": False, "error": f"Code '{raw_code}' has already been used or claimed."}), 400

    # Mark top-up voucher as merged and apply Rule 4 math to active voucher
    conn.execute("UPDATE vouchers SET status = 'merged', claimed_at = ? WHERE id = ?", (utc_now_iso(), topup_v["id"]))
    new_exp = apply_extension_time(conn, active_v["id"], topup_v["duration_minutes"])
    conn.commit()
    conn.close()
    return jsonify(
        {
            "ok": True,
            "added_minutes": topup_v["duration_minutes"],
            "new_expires_at": new_exp,
            "message": f"Added +{int(topup_v['duration_minutes'])} mins to your 2-device session!",
        }
    )


# ---------------------------------------------------------------------------
# 3. Cashier Terminal (/cashier) - Laptop 2
# ---------------------------------------------------------------------------

def require_cashier():
    return session.get("cashier_auth") is True or session.get("admin_auth") is True


@app.route("/cashier")
def cashier_page():
    conn = get_db()
    settings = get_settings(conn)
    client_ip = get_client_ip(conn)
    conn.close()
    return render_template(
        "cashier.html",
        settings=settings,
        client_ip=client_ip,
        authenticated=require_cashier(),
    )


@app.route("/api/cashier/login", methods=["POST"])
def api_cashier_login():
    data = request.get_json(silent=True) or {}
    pin = str(data.get("pin", "")).strip()
    conn = get_db()
    settings = get_settings(conn)
    if pin != settings.get("cashier_pin", "1234") and pin != settings.get("admin_pin", "9999"):
        conn.close()
        return jsonify({"ok": False, "error": "Invalid Staff PIN."}), 401

    session["cashier_auth"] = True
    client_ip = get_client_ip(conn)
    whitelist_staff_device(conn, client_ip, request.headers.get("User-Agent", ""), "Cashier Terminal")
    conn.commit()
    conn.close()
    return jsonify({"ok": True, "whitelisted_ip": client_ip})


@app.route("/api/cashier/logout", methods=["POST"])
def api_cashier_logout():
    session.pop("cashier_auth", None)
    return jsonify({"ok": True})


@app.route("/api/cashier/generate", methods=["POST"])
def api_cashier_generate():
    if not require_cashier():
        return jsonify({"ok": False, "error": "Unauthorized"}), 401
    data = request.get_json(silent=True) or {}
    tier = data.get("tier", "3hr")

    tiers = {
        "3hr": ("Drink / Meal Tier (₱120+)", 180.0),
        "1.5hr": ("Snack / Add-On Tier (₱70–₱119)", 90.0),
        "demo": ("Demo Test Tier (1 Min)", 1.0),
    }
    if tier not in tiers:
        return jsonify({"ok": False, "error": "Invalid pass tier."}), 400

    tier_name, duration_minutes = tiers[tier]
    conn = get_db()
    settings = get_settings(conn)
    code = generate_voucher_code(conn)
    now_iso = utc_now_iso()
    conn.execute(
        """
        INSERT INTO vouchers (code, tier_name, duration_minutes, max_devices, status, created_at)
        VALUES (?, ?, ?, 2, 'unused', ?)
        """,
        (code, tier_name, duration_minutes, now_iso),
    )
    conn.commit()
    portal_host = settings.get("portal_host", "192.168.137.1:3000")
    conn.close()

    claim_url = f"http://{portal_host}/claim?code={code}"
    qr_svg = make_qr_svg(claim_url)
    return jsonify(
        {
            "ok": True,
            "code": code,
            "tier_name": tier_name,
            "duration_minutes": duration_minutes,
            "claim_url": claim_url,
            "qr_svg": qr_svg,
        }
    )


@app.route("/api/cashier/dashboard")
def api_cashier_dashboard():
    if not require_cashier():
        return jsonify({"ok": False, "error": "Unauthorized"}), 401
    conn = get_db()
    pending_orders = [
        dict(r)
        for r in conn.execute(
            """
            SELECT o.*, v.code AS voucher_code, v.expires_at
            FROM extension_orders o
            JOIN vouchers v ON v.id = o.voucher_id
            WHERE o.status = 'pending'
            ORDER BY o.id ASC
            """
        ).fetchall()
    ]
    recent_orders = [
        dict(r)
        for r in conn.execute(
            """
            SELECT o.*, v.code AS voucher_code
            FROM extension_orders o
            JOIN vouchers v ON v.id = o.voucher_id
            WHERE o.status != 'pending'
            ORDER BY o.id DESC
            LIMIT 12
            """
        ).fetchall()
    ]
    recent_vouchers = [
        dict(r)
        for r in conn.execute(
            """
            SELECT v.*, (SELECT COUNT(*) FROM device_sessions d WHERE d.voucher_id = v.id AND d.is_staff = 0) AS device_count
            FROM vouchers v
            ORDER BY v.id DESC
            LIMIT 15
            """
        ).fetchall()
    ]
    conn.close()
    return jsonify(
        {
            "ok": True,
            "pending_orders": pending_orders,
            "recent_orders": recent_orders,
            "recent_vouchers": recent_vouchers,
        }
    )


@app.route("/api/cashier/orders/<int:order_id>/approve", methods=["POST"])
def api_cashier_approve_order(order_id):
    if not require_cashier():
        return jsonify({"ok": False, "error": "Unauthorized"}), 401
    conn = get_db()
    order = conn.execute("SELECT * FROM extension_orders WHERE id = ?", (order_id,)).fetchone()
    if not order:
        conn.close()
        return jsonify({"ok": False, "error": "Order not found."}), 404
    if order["status"] != "pending":
        conn.close()
        return jsonify({"ok": False, "error": f"Order is already {order['status']}."}), 400

    new_exp = apply_extension_time(conn, order["voucher_id"], order["bonus_minutes"])
    conn.execute(
        "UPDATE extension_orders SET status = 'approved', approved_at = ? WHERE id = ?",
        (utc_now_iso(), order_id),
    )
    conn.commit()
    conn.close()
    return jsonify({"ok": True, "new_expires_at": new_exp, "bonus_minutes": order["bonus_minutes"]})


@app.route("/api/cashier/orders/<int:order_id>/reject", methods=["POST"])
def api_cashier_reject_order(order_id):
    if not require_cashier():
        return jsonify({"ok": False, "error": "Unauthorized"}), 401
    conn = get_db()
    order = conn.execute("SELECT * FROM extension_orders WHERE id = ?", (order_id,)).fetchone()
    if not order:
        conn.close()
        return jsonify({"ok": False, "error": "Order not found."}), 404
    if order["status"] != "pending":
        conn.close()
        return jsonify({"ok": False, "error": f"Order is already {order['status']}."}), 400

    conn.execute(
        "UPDATE extension_orders SET status = 'rejected', gcash_ref_no = NULL WHERE id = ?",
        (order_id,),
    )
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


# ---------------------------------------------------------------------------
# 4. Owner Admin (/admin) - Laptop 1
# ---------------------------------------------------------------------------

def require_admin():
    return session.get("admin_auth") is True


@app.route("/admin")
def admin_page():
    conn = get_db()
    settings = get_settings(conn)
    conn.close()
    return render_template("admin.html", settings=settings, authenticated=require_admin())


@app.route("/api/admin/login", methods=["POST"])
def api_admin_login():
    data = request.get_json(silent=True) or {}
    pin = str(data.get("pin", "")).strip()
    conn = get_db()
    settings = get_settings(conn)
    if pin != settings.get("admin_pin", "9999"):
        conn.close()
        return jsonify({"ok": False, "error": "Invalid Admin PIN."}), 401

    session["admin_auth"] = True
    session["cashier_auth"] = True
    client_ip = get_client_ip(conn)
    whitelist_staff_device(conn, client_ip, request.headers.get("User-Agent", ""), "Owner Admin")
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


@app.route("/api/admin/logout", methods=["POST"])
def api_admin_logout():
    session.pop("admin_auth", None)
    return jsonify({"ok": True})


@app.route("/api/admin/dashboard")
def api_admin_dashboard():
    if not require_admin():
        return jsonify({"ok": False, "error": "Unauthorized"}), 401
    conn = get_db()
    settings = get_settings(conn)
    now = utc_now()

    rev_row = conn.execute(
        "SELECT COALESCE(SUM(total_php), 0) AS total_rev, COUNT(*) AS approved_count FROM extension_orders WHERE status = 'approved'"
    ).fetchone()
    pending_count = conn.execute("SELECT COUNT(*) FROM extension_orders WHERE status = 'pending'").fetchone()[0]

    # Live connected guest devices
    raw_devices = conn.execute(
        """
        SELECT d.id, d.ip_address, d.mac_address, d.device_label, d.is_staff, d.last_seen_at,
               v.id AS voucher_id, v.code AS voucher_code, v.tier_name, v.status AS voucher_status, v.expires_at
        FROM device_sessions d
        LEFT JOIN vouchers v ON v.id = d.voucher_id
        ORDER BY d.is_staff DESC, d.last_seen_at DESC
        """
    ).fetchall()

    devices = []
    active_voucher_ids = set()
    for r in raw_devices:
        d = dict(r)
        if d["is_staff"]:
            d["remaining_seconds"] = None
            d["access_state"] = "STAFF WHITELIST"
        else:
            exp = parse_iso(d["expires_at"])
            rem = max(0, int((exp - now).total_seconds())) if exp and d["voucher_status"] == "active" else 0
            d["remaining_seconds"] = rem
            if rem > 0:
                d["access_state"] = "ONLINE"
                active_voucher_ids.add(d["voucher_id"])
            elif d["voucher_status"] == "revoked":
                d["access_state"] = "REVOKED"
            else:
                d["access_state"] = "PAUSED (00:00)"
        devices.append(d)

    menu_items = [
        dict(r) for r in conn.execute("SELECT * FROM menu_items ORDER BY category, name").fetchall()
    ]

    recent_orders = [
        dict(r)
        for r in conn.execute(
            """
            SELECT o.*, v.code AS voucher_code
            FROM extension_orders o
            JOIN vouchers v ON v.id = o.voucher_id
            ORDER BY o.id DESC
            LIMIT 20
            """
        ).fetchall()
    ]

    conn.close()
    return jsonify(
        {
            "ok": True,
            "kpis": {
                "extension_revenue_php": float(rev_row["total_rev"]),
                "approved_orders": int(rev_row["approved_count"]),
                "pending_orders": int(pending_count),
                "active_study_tables": len(active_voucher_ids),
                "simulation_mode": settings.get("simulation_mode", "0") == "1",
            },
            "devices": devices,
            "menu_items": menu_items,
            "recent_orders": recent_orders,
            "settings": {
                "cafe_name": settings.get("cafe_name", ""),
                "portal_host": settings.get("portal_host", "192.168.137.1:3000"),
                "gcash_number": settings.get("gcash_number", ""),
                "gcash_account_name": settings.get("gcash_account_name", ""),
                "gcash_qr_path": settings.get("gcash_qr_path", "/static/default_gcash_qr.svg"),
                "simulation_mode": settings.get("simulation_mode", "0"),
            },
        }
    )


@app.route("/api/admin/vouchers/<int:voucher_id>/extend", methods=["POST"])
def api_admin_extend_voucher(voucher_id):
    if not require_admin():
        return jsonify({"ok": False, "error": "Unauthorized"}), 401
    data = request.get_json(silent=True) or {}
    minutes = float(data.get("minutes", 30))
    conn = get_db()
    new_exp = apply_extension_time(conn, voucher_id, minutes)
    if not new_exp:
        conn.close()
        return jsonify({"ok": False, "error": "Voucher not found."}), 404
    conn.commit()
    conn.close()
    return jsonify({"ok": True, "new_expires_at": new_exp})


@app.route("/api/admin/vouchers/<int:voucher_id>/revoke", methods=["POST"])
def api_admin_revoke_voucher(voucher_id):
    if not require_admin():
        return jsonify({"ok": False, "error": "Unauthorized"}), 401
    conn = get_db()
    conn.execute(
        "UPDATE vouchers SET status = 'revoked', expires_at = ? WHERE id = ?",
        (utc_now_iso(), voucher_id),
    )
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


@app.route("/api/admin/menu", methods=["POST"])
def api_admin_add_menu():
    if not require_admin():
        return jsonify({"ok": False, "error": "Unauthorized"}), 401
    data = request.get_json(silent=True) or {}
    name = str(data.get("name", "")).strip()
    category = str(data.get("category", "Drinks")).strip()
    price_php = float(data.get("price_php", 0))
    bonus_minutes = int(data.get("bonus_minutes", 90))
    if not name or price_php <= 0 or bonus_minutes <= 0:
        return jsonify({"ok": False, "error": "Provide valid name, price, and bonus minutes."}), 400
    conn = get_db()
    cur = conn.execute(
        "INSERT INTO menu_items (name, category, price_php, bonus_minutes, is_available) VALUES (?, ?, ?, ?, 1)",
        (name, category, price_php, bonus_minutes),
    )
    conn.commit()
    item_id = cur.lastrowid
    conn.close()
    return jsonify({"ok": True, "id": item_id})


@app.route("/api/admin/menu/<int:item_id>", methods=["PUT", "DELETE"])
def api_admin_edit_menu(item_id):
    if not require_admin():
        return jsonify({"ok": False, "error": "Unauthorized"}), 401
    conn = get_db()
    if request.method == "DELETE":
        conn.execute("DELETE FROM menu_items WHERE id = ?", (item_id,))
        conn.commit()
        conn.close()
        return jsonify({"ok": True})

    data = request.get_json(silent=True) or {}
    row = conn.execute("SELECT * FROM menu_items WHERE id = ?", (item_id,)).fetchone()
    if not row:
        conn.close()
        return jsonify({"ok": False, "error": "Item not found."}), 404

    name = str(data.get("name", row["name"])).strip()
    category = str(data.get("category", row["category"])).strip()
    price_php = float(data.get("price_php", row["price_php"]))
    bonus_minutes = int(data.get("bonus_minutes", row["bonus_minutes"]))
    is_available = int(data.get("is_available", row["is_available"]))

    conn.execute(
        "UPDATE menu_items SET name = ?, category = ?, price_php = ?, bonus_minutes = ?, is_available = ? WHERE id = ?",
        (name, category, price_php, bonus_minutes, is_available, item_id),
    )
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


@app.route("/api/admin/settings", methods=["POST"])
def api_admin_settings():
    if not require_admin():
        return jsonify({"ok": False, "error": "Unauthorized"}), 401
    data = request.get_json(silent=True) or {}
    allowed_keys = {
        "cafe_name",
        "portal_host",
        "gcash_number",
        "gcash_account_name",
        "cashier_pin",
        "admin_pin",
        "simulation_mode",
    }
    conn = get_db()
    for k, v in data.items():
        if k in allowed_keys and str(v).strip() != "":
            conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", (k, str(v).strip()))
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


@app.route("/api/admin/upload-qr", methods=["POST"])
def api_admin_upload_qr():
    if not require_admin():
        return jsonify({"ok": False, "error": "Unauthorized"}), 401
    if "qr_file" not in request.files:
        return jsonify({"ok": False, "error": "No file uploaded."}), 400
    file = request.files["qr_file"]
    if not file.filename:
        return jsonify({"ok": False, "error": "Empty filename."}), 400
    ext = file.filename.rsplit(".", 1)[-1].lower() if "." in file.filename else ""
    if ext not in ALLOWED_EXTENSIONS:
        return jsonify({"ok": False, "error": "Only PNG, JPG, WEBP, or SVG allowed."}), 400

    filename = secure_filename(f"cafe_gcash_qr.{ext}")
    save_path = os.path.join(UPLOAD_FOLDER, filename)
    file.save(save_path)
    web_path = f"/static/uploads/{filename}"

    conn = get_db()
    conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('gcash_qr_path', ?)", (web_path,))
    conn.commit()
    conn.close()
    return jsonify({"ok": True, "gcash_qr_path": web_path})


@app.route("/api/admin/export-csv")
def api_admin_export_csv():
    """Phase 3 Bonus: CSV Revenue Report Export."""
    if not require_admin():
        return jsonify({"ok": False, "error": "Unauthorized"}), 401
    conn = get_db()
    rows = conn.execute(
        """
        SELECT o.id, o.created_at, o.approved_at, v.code AS voucher_code, o.table_number,
               o.items_summary, o.total_php, o.bonus_minutes, o.payment_method, o.gcash_ref_no, o.status
        FROM extension_orders o
        JOIN vouchers v ON v.id = o.voucher_id
        ORDER BY o.id DESC
        """
    ).fetchall()
    conn.close()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        [
            "Order ID",
            "Created At (UTC)",
            "Approved At (UTC)",
            "Voucher Code",
            "Table #",
            "Items",
            "Total (PHP)",
            "Bonus Minutes",
            "Payment Method",
            "GCash Ref #",
            "Status",
        ]
    )
    for r in rows:
        writer.writerow([r[col] for col in r.keys()])

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=brewmeter_revenue_report.csv"},
    )


if __name__ == "__main__":
    host = os.environ.get("BREWMETER_HOST", "0.0.0.0")
    port = int(os.environ.get("BREWMETER_PORT", "3000"))
    print(f"BrewMeter Web Server running on http://{host}:{port}")
    app.run(host=host, port=port, debug=False, threaded=True)
