import base64
import ctypes
from ctypes import wintypes
import json
import logging
import os
import shutil
import sys
import threading
from pathlib import Path
from urllib.parse import urlparse

log = logging.getLogger("osint")

if getattr(sys, "frozen", False):
    BUNDLE = Path(sys._MEIPASS)
    ROOT = Path(sys.executable).resolve().parent
    WEB_DIR = BUNDLE / "web"
    RESOURCES_DIR = BUNDLE / "app" / "resources"
else:
    ROOT = Path(__file__).resolve().parent.parent
    WEB_DIR = ROOT / "web"
    RESOURCES_DIR = Path(__file__).resolve().parent / "resources"


def _data_dir() -> Path:
    env_dir = os.environ.get("OSINT_DATA_DIR")
    candidates = [Path(env_dir)] if env_dir else [
        ROOT / "data",
        Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "OsintHunter" / "data",
    ]
    for d in candidates:
        try:
            d.mkdir(parents=True, exist_ok=True)
            probe = d / ".write-test"
            probe.write_text("ok")
            probe.unlink()
            return d
        except OSError:
            continue
    raise RuntimeError("No hay ninguna carpeta con permiso de escritura para guardar los datos")


DATA_DIR = _data_dir()

SETTINGS_FILE = DATA_DIR / "settings.json"
KEYRING_SERVICE = os.environ.get("OSINT_KEYRING_SERVICE", "OsintHunter")

API_KEYS: dict[str, tuple[str, str]] = {
    "shodan": ("Shodan", "https://account.shodan.io/"),
    "censys_id": ("Censys API ID", "https://search.censys.io/account/api"),
    "censys_secret": ("Censys API Secret", "https://search.censys.io/account/api"),
    "theharvester_api": ("theHarvester API", "https://github.com/laramies/theHarvester"),
    "hikerapi": ("HikerAPI (Instagram OSINT)", "https://hikerapi.com/"),
    "whatsapp_rapidapi": ("WhatsApp OSINT (RapidAPI)", "https://rapidapi.com/inutil-inutil-default/api/whatsapp-osint"),
    "virustotal": ("VirusTotal", "https://www.virustotal.com/gui/my-apikey"),
    "hunter": ("Hunter.io", "https://hunter.io/api-keys"),
    "abuseipdb": ("AbuseIPDB", "https://www.abuseipdb.com/account/api"),
    "abusech": ("abuse.ch Auth-Key (URLhaus, ThreatFox, MalwareBazaar)", "https://auth.abuse.ch/"),
    "urlscan": ("URLScan.io", "https://urlscan.io/user/profile/"),
    "greynoise": ("GreyNoise Community", "https://viz.greynoise.io/account/api-key"),
    "github": ("GitHub token (sube el límite de 60 a 5000 peticiones/h)", "https://github.com/settings/tokens"),
    "numverify": ("Numverify", "https://numverify.com/product"),
    "hibp": ("Have I Been Pwned (de pago)", "https://haveibeenpwned.com/API/Key"),
    "serper": ("Serper.dev (Google; 2500 búsquedas gratis, mejora la búsqueda de personas)", "https://serper.dev/api-key"),
    "brave": ("Brave Search API (alternativa a Serper)", "https://api-dashboard.search.brave.com/app/keys"),
    "ai": ("Clave del proveedor de IA (no hace falta con Ollama local)", "https://console.groq.com/keys"),
}

API_KEY_ENV: dict[str, str] = {
    "shodan": "SHODAN_API_KEY",
    "censys_id": "CENSYS_API_ID",
    "censys_secret": "CENSYS_API_SECRET",
    "theharvester_api": "THEHARVESTER_API_KEY",
    "virustotal": "VIRUSTOTAL_API_KEY",
    "hunter": "HUNTER_API_KEY",
    "abuseipdb": "ABUSEIPDB_API_KEY",
    "abusech": "ABUSECH_AUTH_KEY",
    "urlscan": "URLSCAN_API_KEY",
    "greynoise": "GREYNOISE_API_KEY",
    "github": "GITHUB_TOKEN",
    "numverify": "NUMVERIFY_API_KEY",
    "hibp": "HIBP_API_KEY",
    "serper": "SERPER_API_KEY",
    "brave": "BRAVE_API_KEY",
    "ai": "AI_API_KEY",
    "hikerapi": "HIKERAPI_TOKEN",
    "whatsapp_rapidapi": "RAPIDAPI_KEY",
}

DEFAULT_SETTINGS = {
    "api_keys": {},
    "ai_base_url": "",
    "ai_model": "",
    "default_region": "",
    "whatsapp_owner_number": "",
    "sherlock_db": True,
    "include_nsfw": False,
    "username_timeout": 15,
    "max_pivot_entities": 25,
    "lang": "es",
    "http_proxy": "",
    "tor_proxy": "socks5://127.0.0.1:9050",
    "use_tor": False,
    "tor_modules": ["ahmia_onion"],
    "use_curl_cffi": True,
    "http_cache_ttl": 3600,
    "domain_rate_limit": 4.0,
    "use_wmn": True,
    "use_maigret": False,
    "scan_preset": "standard",
    "enable_ocr": True,
    "enable_whisper": True,
    "whisper_model": "base",
    "enable_clip_photos": False,
    "enable_face_match": False,
    "enable_playwright": False,
    "playwright_profile": False,
    "alert_discord_webhook": "",
    "alert_telegram_token": "",
    "alert_telegram_chat_id": "",
    "alert_windows_toast": True,
}



class _DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _dpapi_available() -> bool:
    return sys.platform == "win32" and hasattr(ctypes, "windll") and hasattr(ctypes.windll, "crypt32")


def _dpapi_encrypt(plaintext: str) -> str | None:
    if not _dpapi_available():
        return None
    try:
        raw = plaintext.encode("utf-8")
        buf = ctypes.create_string_buffer(raw, len(raw))
        blob_in = _DATA_BLOB(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
        blob_out = _DATA_BLOB()
        crypt32 = ctypes.windll.crypt32
        crypt32.CryptProtectData.argtypes = [
            ctypes.POINTER(_DATA_BLOB), wintypes.LPCWSTR, ctypes.POINTER(_DATA_BLOB),
            ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_DATA_BLOB),
        ]
        crypt32.CryptProtectData.restype = wintypes.BOOL
        if not crypt32.CryptProtectData(ctypes.byref(blob_in), "OsintHunter", None, None, None, 0x01, ctypes.byref(blob_out)):
            return None
        try:
            enc = ctypes.string_at(blob_out.pbData, blob_out.cbData)
            return "dpapi:" + base64.b64encode(enc).decode("ascii")
        finally:
            ctypes.windll.kernel32.LocalFree(blob_out.pbData)
    except Exception:
        return None


def _dpapi_decrypt(token: str) -> str | None:
    if not token.startswith("dpapi:") or not _dpapi_available():
        return None
    try:
        raw = base64.b64decode(token[6:])
        buf = ctypes.create_string_buffer(raw, len(raw))
        blob_in = _DATA_BLOB(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
        blob_out = _DATA_BLOB()
        crypt32 = ctypes.windll.crypt32
        crypt32.CryptUnprotectData.argtypes = [
            ctypes.POINTER(_DATA_BLOB), ctypes.c_void_p, ctypes.POINTER(_DATA_BLOB),
            ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_DATA_BLOB),
        ]
        crypt32.CryptUnprotectData.restype = wintypes.BOOL
        if not crypt32.CryptUnprotectData(ctypes.byref(blob_in), None, None, None, None, 0x01, ctypes.byref(blob_out)):
            return None
        try:
            dec = ctypes.string_at(blob_out.pbData, blob_out.cbData)
            return dec.decode("utf-8")
        finally:
            ctypes.windll.kernel32.LocalFree(blob_out.pbData)
    except Exception:
        return None



def _init_keyring():
    if os.environ.get("OSINT_DISABLE_KEYRING") == "1":
        return None
    try:
        import keyring
        kr = keyring.get_keyring()
        mod_name = type(kr).__module__.lower()
        if ("fail" in mod_name or "null" in mod_name) and sys.platform == "win32":
            from keyring.backends.Windows import WinVaultKeyring
            kr = WinVaultKeyring()
            keyring.set_keyring(kr)
            mod_name = type(kr).__module__.lower()
        if "fail" in mod_name or "null" in mod_name:
            return None
        return keyring
    except Exception:
        return None


class Settings:
    def __init__(self, path: Path = SETTINGS_FILE, service: str = KEYRING_SERVICE):
        self.path = path
        self.service = service
        self._lock = threading.Lock()
        self._keyring = _init_keyring()
        self.data = dict(DEFAULT_SETTINGS)
        self._keys: dict[str, str] = {}
        self.storage_backend = "keyring" if self._keyring else ("dpapi" if _dpapi_available() else "json")

        disk_data: dict = {}
        if path.exists():
            try:
                disk_data = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(disk_data, dict):
                    for k, v in disk_data.items():
                        if k in DEFAULT_SETTINGS and k != "api_keys":
                            self.data[k] = v
            except (OSError, ValueError):
                disk_data = {}

        if self._keyring:
            for k in API_KEYS:
                try:
                    val = self._keyring.get_password(self.service, k)
                    if val:
                        self._keys[k] = val
                except Exception:
                    pass

        raw_keys = disk_data.get("api_keys") if isinstance(disk_data.get("api_keys"), dict) else {}
        needs_migration_save = False
        has_plaintext_on_disk = False

        for k, raw_val in raw_keys.items():
            if k not in API_KEYS or not isinstance(raw_val, str) or not raw_val.strip():
                continue
            raw_val = raw_val.strip()
            if raw_val.startswith("dpapi:"):
                dec = _dpapi_decrypt(raw_val)
                if dec:
                    if self._keyring:
                        if self._store_in_keyring(k, dec):
                            self._keys[k] = dec
                            needs_migration_save = True
                        else:
                            self._keys[k] = dec
                    else:
                        self._keys[k] = dec
            else:
                has_plaintext_on_disk = True
                self._keys[k] = raw_val
                if self._keyring or _dpapi_available():
                    needs_migration_save = True

        for key, env_name in API_KEY_ENV.items():
            env_value = os.environ.get(env_name, "").strip()
            if env_value:
                self._keys[key] = env_value

        if has_plaintext_on_disk and needs_migration_save:
            self._backup_and_migrate()
        elif needs_migration_save:
            self._write_disk()
        elif self.storage_backend == "json" and has_plaintext_on_disk:
            log.warning("Ni keyring ni DPAPI están disponibles; las claves API permanecen en texto plano en %s", self.path)

        owner_env = re.sub(r"\\D", "", os.environ.get("WHATSAPP_OWNER_NUMBER", ""))
        if owner_env:
            self.data["whatsapp_owner_number"] = owner_env

        self.data["api_keys"] = dict(self._keys)

    def _store_in_keyring(self, k: str, v: str) -> bool:
        if not self._keyring:
            return False
        try:
            if v:
                self._keyring.set_password(self.service, k, v)
            else:
                try:
                    self._keyring.delete_password(self.service, k)
                except Exception:
                    pass
            return True
        except Exception as e:
            log.warning("No se pudo guardar la clave '%s' en keyring (%s), usando fallback.", k, e)
            return False

    def _backup_and_migrate(self) -> None:
        if self.path.exists():
            bak = self.path.with_name(self.path.name + ".bak")
            try:
                shutil.copy2(self.path, bak)
            except OSError as e:
                log.warning("No se pudo crear copia de respaldo %s: %s", bak, e)
        for k, v in list(self._keys.items()):
            if self._keyring:
                self._store_in_keyring(k, v)
        self._write_disk()

    def _serialize_keys_for_disk(self) -> dict[str, str]:
        if self._keyring:
            return {}
        if _dpapi_available():
            out = {}
            for k, v in self._keys.items():
                if v:
                    enc = _dpapi_encrypt(v)
                    if enc:
                        out[k] = enc
                    else:
                        log.warning("Fallo al cifrar la clave '%s' con DPAPI; se guardará en JSON.", k)
                        out[k] = v
            return out
        log.warning("Guardando claves API en texto plano en %s (keyring y DPAPI no disponibles)", self.path)
        return dict(self._keys)

    def _write_disk(self) -> None:
        payload = {k: v for k, v in self.data.items() if k != "api_keys"}
        payload["api_keys"] = self._serialize_keys_for_disk()
        self.path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")

    def get(self, name: str, default=None):
        return self.data.get(name, default)

    def key(self, name: str) -> str | None:
        env_name = API_KEY_ENV.get(name)
        return self._keys.get(name) or (os.environ.get(env_name) if env_name else None) or None

    def update(self, changes: dict) -> None:
        changes = dict(changes)
        if "whatsapp_owner_number" in changes:
            import re
            owner = changes["whatsapp_owner_number"]
            owner = re.sub(r"\D", "", owner) if isinstance(owner, str) else ""
            if owner and not 7 <= len(owner) <= 15:
                raise ValueError("El número propio de WhatsApp debe estar en formato internacional E.164.")
            changes["whatsapp_owner_number"] = owner
        if "ai_base_url" in changes:
            val = (changes["ai_base_url"] or "").strip() if isinstance(changes["ai_base_url"], str) else ""
            if val:
                parsed = urlparse(val)
                if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc or any(c.isspace() for c in val):
                    raise ValueError("URL base de IA no válida: solo se permiten esquemas http o https")
            changes["ai_base_url"] = val

        with self._lock:
            for k, v in (changes.pop("api_keys", None) or {}).items():
                if k not in API_KEYS:
                    continue
                env_name = API_KEY_ENV.get(k)
                if env_name and os.environ.get(env_name, "").strip():
                    continue
                v = (v or "").strip()
                if v:
                    self._keys[k] = v
                    if self._keyring and not self._store_in_keyring(k, v):
                        self._keyring = None
                        self.storage_backend = "dpapi" if _dpapi_available() else "json"
                else:
                    self._keys.pop(k, None)
                    if self._keyring:
                        self._store_in_keyring(k, "")
            self.data["api_keys"] = dict(self._keys)
            for k, v in changes.items():
                if k in DEFAULT_SETTINGS and k != "api_keys":
                    self.data[k] = v
            self._write_disk()

    def public(self) -> dict:
        keys = dict(self._keys)
        for key, env_name in API_KEY_ENV.items():
            if os.environ.get(env_name):
                keys.setdefault(key, os.environ[env_name])
        out = {k: v for k, v in self.data.items() if k != "api_keys"}
        out["api_keys"] = {
            k: {
                "label": label,
                "url": url,
                "set": bool(keys.get(k)),
                "masked": (keys[k][:3] + "…" + keys[k][-3:]) if len(keys.get(k) or "") > 8 else ("•••" if keys.get(k) else ""),
            }
            for k, (label, url) in API_KEYS.items()
        }
        return out


settings = Settings()
