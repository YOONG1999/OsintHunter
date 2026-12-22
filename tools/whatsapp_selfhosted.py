#!/usr/bin/env python3
"""Auditoría local de la cuenta WhatsApp propia mediante Neonize.

Ejecutar en el PC del titular. La sesión SQLite nunca debe subirse a Git ni enviarse a Render.
"""
import json
import os
import re
import sys
from pathlib import Path

try:
    from neonize.client import NewClient
    from neonize.events import ConnectedEv
except ImportError:
    print("Falta Neonize. Instalá requirements-local-whatsapp.txt", file=sys.stderr)
    raise SystemExit(2)


ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data" / "whatsapp"
DATA.mkdir(parents=True, exist_ok=True)
SESSION = DATA / "owner_session.db"
OWNER = re.sub(r"\D", "", os.environ.get("WHATSAPP_OWNER_NUMBER", ""))

if not 7 <= len(OWNER) <= 15:
    raise SystemExit("Definí WHATSAPP_OWNER_NUMBER con tu número internacional, solo dígitos.")


def safe_call(label, fn):
    try:
        value = fn()
        return {"status": "ok", "data": str(value)[:12000]}
    except Exception as exc:
        return {"status": "error", "error": type(exc).__name__, "detail": str(exc)[:500]}


client = NewClient(str(SESSION))
finished = False


@client.event(ConnectedEv)
def on_connected(current, _event):
    global finished
    if finished:
        return
    finished = True
    me = getattr(current, "me", None)
    jid = getattr(getattr(me, "ID", None), "User", "")
    own_digits = re.sub(r"\D", "", str(jid))
    if own_digits != OWNER:
        print(json.dumps({
            "status": "blocked",
            "reason": "La sesión vinculada no coincide con WHATSAPP_OWNER_NUMBER.",
            "session_number_suffix": own_digits[-4:] if own_digits else None,
        }, ensure_ascii=False, indent=2))
        current.disconnect()
        return

    target = own_digits
    report = {
        "mode": "self-hosted",
        "account": "verified_against_configured_owner_number",
        "number_suffix": target[-4:],
        "session_storage": str(SESSION),
        "results": {},
        "note": "Datos consultados mediante la sesión local del titular. No se transmiten a OsintHunter/Render.",
    }
    report["results"]["account"] = safe_call("account", lambda: current.get_me())
    report["results"]["profile_picture"] = safe_call("profile_picture", lambda: current.get_profile_picture(target))
    report["results"]["linked_devices"] = safe_call("linked_devices", lambda: current.get_user_devices(target))
    report["results"]["privacy_settings"] = safe_call("privacy_settings", lambda: current.get_privacy_settings())
    report["results"]["status_privacy"] = safe_call("status_privacy", lambda: current.get_status_privacy())
    report["results"]["self_lookup"] = safe_call("self_lookup", lambda: current.get_user_info(target))
    output = DATA / "self_audit.json"
    output.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"status": "complete", "report": str(output), "results": report["results"]}, ensure_ascii=False, indent=2))
    current.disconnect()


if __name__ == "__main__":
    print("Vinculá únicamente tu propia cuenta. En el primer inicio aparecerá un QR.")
    print("WhatsApp → Dispositivos vinculados → Vincular un dispositivo.")
    client.connect()
