import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlparse

from .config import DATA_DIR

DB_PATH = DATA_DIR / "link_intel.db"


def _connect():
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS links(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            token TEXT NOT NULL UNIQUE,
            owner_id TEXT NOT NULL,
            target_url TEXT NOT NULL,
            created REAL NOT NULL,
            active INTEGER NOT NULL DEFAULT 1
        );
        CREATE TABLE IF NOT EXISTS visits(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            link_id INTEGER NOT NULL,
            visited REAL NOT NULL,
            ip TEXT NOT NULL,
            user_agent TEXT NOT NULL DEFAULT '',
            accept_language TEXT NOT NULL DEFAULT '',
            referer TEXT NOT NULL DEFAULT '',
            FOREIGN KEY(link_id) REFERENCES links(id)
        );
        CREATE INDEX IF NOT EXISTS idx_link_owner ON links(owner_id, created);
        CREATE INDEX IF NOT EXISTS idx_visit_link ON visits(link_id, visited);
    """)
    columns = {row["name"] for row in conn.execute("PRAGMA table_info(visits)").fetchall()}
    migrations = {
        "country": "TEXT NOT NULL DEFAULT ''",
        "region": "TEXT NOT NULL DEFAULT ''",
        "city": "TEXT NOT NULL DEFAULT ''",
        "postal_code": "TEXT NOT NULL DEFAULT ''",
        "timezone": "TEXT NOT NULL DEFAULT ''",
        "isp": "TEXT NOT NULL DEFAULT ''",
        "organization": "TEXT NOT NULL DEFAULT ''",
        "asn": "TEXT NOT NULL DEFAULT ''",
        "geo_status": "TEXT NOT NULL DEFAULT 'pending'",
        "geo_source": "TEXT NOT NULL DEFAULT ''",
        "latitude": "REAL",
        "longitude": "REAL",
        "device_info": "TEXT NOT NULL DEFAULT '{}'",
        "sec_ch_ua": "TEXT NOT NULL DEFAULT ''",
        "sec_ch_ua_platform": "TEXT NOT NULL DEFAULT ''",
        "sec_ch_ua_mobile": "TEXT NOT NULL DEFAULT ''",
        "sec_ch_ua_model": "TEXT NOT NULL DEFAULT ''",
        "sec_ch_ua_platform_version": "TEXT NOT NULL DEFAULT ''",
        "sec_ch_ua_arch": "TEXT NOT NULL DEFAULT ''",
        "sec_ch_ua_bitness": "TEXT NOT NULL DEFAULT ''",
        "origin": "TEXT NOT NULL DEFAULT ''",
        "sec_fetch_site": "TEXT NOT NULL DEFAULT ''",
        "sec_fetch_mode": "TEXT NOT NULL DEFAULT ''",
        "sec_fetch_dest": "TEXT NOT NULL DEFAULT ''",
        "accept_encoding": "TEXT NOT NULL DEFAULT ''",
        "network_type": "TEXT NOT NULL DEFAULT ''",
        "hostname": "TEXT NOT NULL DEFAULT ''",
        "company": "TEXT NOT NULL DEFAULT ''",
        "company_domain": "TEXT NOT NULL DEFAULT ''",
        "company_type": "TEXT NOT NULL DEFAULT ''",
        "network_prefix": "TEXT NOT NULL DEFAULT ''",
        "ip_rir": "TEXT NOT NULL DEFAULT ''",
        "asn_route": "TEXT NOT NULL DEFAULT ''",
        "asn_type": "TEXT NOT NULL DEFAULT ''",
        "asn_country": "TEXT NOT NULL DEFAULT ''",
        "is_mobile_network": "INTEGER",
        "is_datacenter": "INTEGER",
        "is_tor": "INTEGER",
        "is_proxy": "INTEGER",
        "is_vpn": "INTEGER",
        "is_abuser": "INTEGER",
        "threat_source": "TEXT NOT NULL DEFAULT ''",
    }
    for name, declaration in migrations.items():
        if name not in columns:
            conn.execute(f"ALTER TABLE visits ADD COLUMN {name} {declaration}")
    return conn


@contextmanager
def _db():
    conn = _connect()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def validate_target(value: str) -> str:
    value = (value or "").strip()
    parsed = urlparse(value)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("Ingresá una URL pública válida que empiece con https:// o http://.")
    host = parsed.hostname.lower().rstrip(".")
    if host in {"localhost", "localhost.localdomain"} or host.endswith(".localhost") or host.endswith(".local"):
        raise ValueError("No se permiten destinos locales o privados.")
    if parsed.port and parsed.port not in {80, 443, 8080, 8443}:
        raise ValueError("El puerto del destino no está permitido.")
    return value


def _signing_secret() -> bytes:
    configured = os.environ.get("OSINT_LINK_SECRET", "").strip()
    if configured:
        return configured.encode("utf-8")
    path = DATA_DIR / ".link-intel-secret"
    try:
        return path.read_text(encoding="utf-8").strip().encode("utf-8")
    except OSError:
        value = secrets.token_urlsafe(48)
        try:
            with path.open("x", encoding="utf-8") as handle:
                handle.write(value)
        except FileExistsError:
            value = path.read_text(encoding="utf-8").strip()
        return value.encode("utf-8")


def _encode_token(owner_id: str, target_url: str, created: float) -> str:
    payload = json.dumps(
        {"v": 1, "owner": str(owner_id), "target": target_url, "created": created, "nonce": secrets.token_urlsafe(12)},
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    encoded = base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")
    signature = hmac.new(_signing_secret(), encoded.encode("ascii"), hashlib.sha256).digest()
    signed = base64.urlsafe_b64encode(signature).decode("ascii").rstrip("=")
    return "v1." + encoded + "." + signed


def _decode_token(token: str) -> dict | None:
    if not isinstance(token, str) or len(token) > 8192:
        return None
    try:
        version, encoded, supplied = token.split(".", 2)
        if version != "v1":
            return None
        expected = base64.urlsafe_b64encode(
            hmac.new(_signing_secret(), encoded.encode("ascii"), hashlib.sha256).digest()
        ).decode("ascii").rstrip("=")
        if not hmac.compare_digest(supplied, expected):
            return None
        raw = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
        payload = json.loads(raw.decode("utf-8"))
        if payload.get("v") != 1 or not isinstance(payload.get("owner"), str) or not payload.get("owner"):
            return None
        target_url = validate_target(payload.get("target", ""))
        created = float(payload.get("created"))
        if created <= 0:
            return None
        return {"owner_id": payload["owner"], "target_url": target_url, "created": created}
    except (ValueError, TypeError, KeyError, UnicodeError, json.JSONDecodeError):
        return None


def create_link(owner_id: str, target_url: str) -> dict:
    target_url = validate_target(target_url)
    now = time.time()
    token = _encode_token(owner_id, target_url, now)
    with _db() as conn:
        cur = conn.execute(
            "INSERT INTO links(token, owner_id, target_url, created) VALUES(?,?,?,?)",
            (token, owner_id, target_url, now),
        )
        return {"id": cur.lastrowid, "token": token, "target_url": target_url, "created": now, "visits": 0}


def list_links(owner_id: str) -> list[dict]:
    with _connect() as conn:
        rows = conn.execute("""
            SELECT l.id, l.token, l.target_url, l.created, l.active, COUNT(v.id) AS visits
            FROM links l LEFT JOIN visits v ON v.link_id=l.id
            WHERE l.owner_id=? GROUP BY l.id ORDER BY l.created DESC LIMIT 200
        """, (owner_id,)).fetchall()
        return [dict(row) for row in rows]


def get_public_link(token: str) -> dict | None:
    with _db() as conn:
        row = conn.execute(
            "SELECT id, target_url, active FROM links WHERE token=?", (token,)
        ).fetchone()
        if row:
            if not row["active"]:
                return None
            owner = conn.execute("SELECT owner_id FROM links WHERE id=?", (row["id"],)).fetchone()
            return {"id": row["id"], "owner_id": owner["owner_id"] if owner else "", "target_url": row["target_url"]}
        payload = _decode_token(token)
        if not payload:
            return None
        conn.execute(
            "INSERT OR IGNORE INTO links(token, owner_id, target_url, created) VALUES(?,?,?,?)",
            (token, payload["owner_id"], payload["target_url"], payload["created"]),
        )
        row = conn.execute(
            "SELECT id, target_url, active FROM links WHERE token=?", (token,)
        ).fetchone()
        if not row or not row["active"]:
            return None
        owner = conn.execute("SELECT owner_id FROM links WHERE id=?", (row["id"],)).fetchone()
        return {"id": row["id"], "owner_id": owner["owner_id"] if owner else "", "target_url": row["target_url"]}


def record_visit(link_id: int, ip: str, user_agent: str, language: str, referer: str, headers: dict | None = None) -> int:
    headers = headers or {}
    fields = ("sec_ch_ua", "sec_ch_ua_platform", "sec_ch_ua_mobile", "sec_ch_ua_model", "sec_ch_ua_platform_version", "sec_ch_ua_arch", "sec_ch_ua_bitness", "origin", "sec_fetch_site", "sec_fetch_mode", "sec_fetch_dest", "accept_encoding")
    values = [str(headers.get(name) or "")[:512] for name in fields]
    with _connect() as conn:
        cur = conn.execute(
            """INSERT INTO visits(link_id, visited, ip, user_agent, accept_language, referer,
               sec_ch_ua, sec_ch_ua_platform, sec_ch_ua_mobile, sec_ch_ua_model, sec_ch_ua_platform_version,
               sec_ch_ua_arch, sec_ch_ua_bitness, origin, sec_fetch_site, sec_fetch_mode, sec_fetch_dest, accept_encoding)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (link_id, time.time(), ip[:64], user_agent[:512], language[:128], referer[:512], *values),
        )
        return int(cur.lastrowid)



def update_visit_device_info(visit_id: int, link_id: int, device_info: dict) -> bool:
    allowed = {
        "device_model", "device_manufacturer", "device_name", "device_release_year", "platform", "navigator_platform", "platform_version", "browser", "browser_version", "architecture",
        "bitness", "mobile", "screen_width", "screen_height", "viewport_width", "viewport_height",
        "pixel_ratio", "color_depth", "orientation", "touch_points", "cpu_cores", "device_memory_gb",
        "timezone", "timezone_offset_minutes", "language", "languages", "online", "cookies_enabled", "session_storage_available", "indexed_db", "service_worker", "screen_depth", "screen_avail_width", "screen_avail_height", "referrer", "pdf_viewer",
        "connection_type", "connection_effective_type", "connection_downlink_mbps", "connection_rtt_ms",
        "connection_save_data", "prefers_dark", "reduced_motion", "user_agent",
        "device_type", "battery_level_percent", "battery_charging", "battery_charging_time_seconds", "battery_discharging_time_seconds",
        "js_enabled", "webgl_supported", "webgl_version", "webgl2_supported", "webrtc_supported", "page_load_ms", "dom_ready_ms", "browser_engine", "screen_orientation_angle", "color_gamut", "hdr_supported", "pointer_type", "hover_supported", "max_touch_points", "browser_full_versions", "device_form_factors", "platform_64bit", "screen_available_width", "screen_available_height", "window_outer_width", "window_outer_height", "pixel_depth", "storage_quota_bytes", "storage_usage_bytes", "storage_persisted", "webgpu_supported", "webassembly_supported", "service_worker_supported", "indexeddb_supported", "local_storage_available", "media_recorder_supported", "media_devices_api_supported", "css_grid_supported", "css_container_queries_supported", "prefers_more_contrast", "forced_colors", "monochrome_display", "do_not_track", "global_privacy_control", "navigation_type", "navigation_redirect_count", "navigation_transfer_bytes", "navigation_encoded_body_bytes", "navigation_decoded_body_bytes", "timing_dns_ms", "timing_connection_ms", "timing_tls_ms", "timing_ttfb_ms", "timing_response_ms", "resource_count", "resource_transfer_bytes", "resource_total_duration_ms", "resource_cached_count",
    }
    clean = {key: value for key, value in device_info.items() if key in allowed}
    encoded = json.dumps(clean, ensure_ascii=False, separators=(",", ":"))[:12000]
    with _connect() as conn:
        cur = conn.execute(
            "UPDATE visits SET device_info=? WHERE id=? AND link_id=?",
            (encoded, visit_id, link_id),
        )
        return cur.rowcount == 1

def update_visit_client_hints(visit_id: int, headers: dict) -> None:
    fields = ("sec_ch_ua_model", "sec_ch_ua_platform_version", "sec_ch_ua_arch", "sec_ch_ua_bitness")
    values = [str(headers.get(name) or "")[:160] for name in fields]
    with _connect() as conn:
        conn.execute(
            "UPDATE visits SET sec_ch_ua_model=?, sec_ch_ua_platform_version=?, sec_ch_ua_arch=?, sec_ch_ua_bitness=? WHERE id=?",
            (*values, visit_id),
        )


def update_visit_network(visit_id: int, network: dict) -> None:
    text_fields = (
        "network_type", "hostname", "company", "company_domain", "company_type", "asn",
        "network_prefix", "ip_rir", "asn_route", "asn_type", "asn_country", "threat_source",
    )
    values = [str(network.get(field) or "")[:240] for field in text_fields]
    bool_fields = ("is_mobile_network", "is_datacenter", "is_tor", "is_proxy", "is_vpn", "is_abuser")
    values.extend(1 if network.get(field) is True else 0 if network.get(field) is False else None for field in bool_fields)
    with _connect() as conn:
        conn.execute(
            """UPDATE visits SET network_type=?, hostname=?, company=?, company_domain=?, company_type=?, asn=?,
               network_prefix=?, ip_rir=?, asn_route=?, asn_type=?, asn_country=?, threat_source=?,
               is_mobile_network=?, is_datacenter=?, is_tor=?, is_proxy=?, is_vpn=?, is_abuser=? WHERE id=?""",
            (*values, visit_id),
        )


def update_visit_geo(visit_id: int, geo: dict) -> None:
    fields = ("country", "region", "city", "postal_code", "timezone", "isp", "organization", "asn", "geo_source")
    values = [str(geo.get(field) or "")[:180] for field in fields]
    try:
        latitude = float(geo.get("latitude")) if geo.get("latitude") is not None else None
        longitude = float(geo.get("longitude")) if geo.get("longitude") is not None else None
        if latitude is not None and not -90 <= latitude <= 90:
            latitude = None
        if longitude is not None and not -180 <= longitude <= 180:
            longitude = None
    except (TypeError, ValueError):
        latitude = longitude = None
    status = str(geo.get("geo_status") or "unavailable")[:32]
    with _connect() as conn:
        conn.execute(
            """UPDATE visits SET country=?, region=?, city=?, postal_code=?, timezone=?,
               isp=?, organization=?, asn=?, geo_source=?, latitude=?, longitude=?, geo_status=? WHERE id=?""",
            (*values, latitude, longitude, status, visit_id),
        )


def list_visits(owner_id: str, link_id: int) -> list[dict] | None:
    with _connect() as conn:
        owned = conn.execute("SELECT id FROM links WHERE id=? AND owner_id=?", (link_id, owner_id)).fetchone()
        if not owned:
            return None
        rows = conn.execute("""
            SELECT visited, ip, user_agent, accept_language, referer, country, region,
                   city, postal_code, timezone, isp, organization, asn, latitude, longitude, geo_status, geo_source,
                   sec_ch_ua, sec_ch_ua_platform, sec_ch_ua_mobile, sec_ch_ua_model, sec_ch_ua_platform_version,
                   sec_ch_ua_arch, sec_ch_ua_bitness, origin, sec_fetch_site, sec_fetch_mode, sec_fetch_dest,
                   accept_encoding, device_info, network_type, hostname, company, company_domain, company_type, network_prefix,
                   ip_rir, asn_route, asn_type, asn_country, is_mobile_network, is_datacenter, is_tor, is_proxy,
                   is_vpn, is_abuser, threat_source
            FROM visits WHERE link_id=? ORDER BY visited DESC LIMIT 1000
        """, (link_id,)).fetchall()
        return [dict(row) for row in rows]
