import asyncio
import html
import ipaddress
import json
import os
import re
import secrets
import smtplib
import socket
import time

import httpx
from email.message import EmailMessage
from contextlib import asynccontextmanager
from html.parser import HTMLParser
from urllib.parse import urlencode, urljoin, urlparse

from fastapi import BackgroundTasks, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse, RedirectResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import __version__
from . import auth as auth_store
from . import link_intel
from .analysis import score_identities
from .config import WEB_DIR, settings
from .db import db
from .engine import engine
from .exif import analyze_image
from .models import ENTITY_TYPES, detect_type
from .modules import REGISTRY
from .modules.username import PROFILE_URLS as MANUAL_PROFILE_URLS

SESSION_TOKEN = secrets.token_urlsafe(32)
STATE_CHANGING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def _validate_ai_base_url(url: str) -> str:
    val = (url or "").strip()
    if not val:
        return ""
    if any(c.isspace() for c in val):
        raise HTTPException(400, "URL base de IA no válida")
    parsed = urlparse(val)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        raise HTTPException(400, "URL base de IA no válida: solo se permiten esquemas http o https")
    return val


from .watchlist import WatchlistManager

watchlist_mgr = WatchlistManager(engine)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    await engine.start()
    watchlist_mgr.start()
    yield
    await watchlist_mgr.stop()
    await engine.stop()



app = FastAPI(title="Blue", version=__version__, lifespan=lifespan)
allowed_hosts = ["127.0.0.1", "localhost"]
render_host = os.environ.get("RENDER_EXTERNAL_HOSTNAME")
if render_host:
    allowed_hosts.append(render_host)
extra_hosts = [x.strip() for x in os.environ.get("OSINT_ALLOWED_HOSTS", "").split(",") if x.strip()]
allowed_hosts.extend(extra_hosts)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=allowed_hosts, www_redirect=False)


class AuthCredentials(BaseModel):
    email: str
    password: str


class PasswordResetIn(BaseModel):
    token: str
    password: str


class LinkIntelCreateIn(BaseModel):
    target_url: str


class AdminUserUpdate(BaseModel):
    status: str | None = None
    role: str | None = None
    plan: str | None = None


def _auth_public_url(request: Request) -> str:
    return (os.environ.get("OSINT_PUBLIC_URL") or str(request.base_url)).rstrip("/")


async def _send_auth_email(to: str, subject: str, body: str) -> bool:
    host = os.environ.get("OSINT_SMTP_HOST")
    sender = os.environ.get("OSINT_SMTP_FROM") or os.environ.get("OSINT_SMTP_USER")
    if not host or not sender:
        return False

    def send():
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = sender
        msg["To"] = to
        msg.set_content(body)
        port = int(os.environ.get("OSINT_SMTP_PORT", "587"))
        user = os.environ.get("OSINT_SMTP_USER", "")
        password = os.environ.get("OSINT_SMTP_PASSWORD", "")
        if os.environ.get("OSINT_SMTP_SSL") == "1":
            with smtplib.SMTP_SSL(host, port, timeout=15) as smtp:
                if user:
                    smtp.login(user, password)
                smtp.send_message(msg)
        else:
            with smtplib.SMTP(host, port, timeout=15) as smtp:
                smtp.ehlo()
                smtp.starttls()
                smtp.ehlo()
                if user:
                    smtp.login(user, password)
                smtp.send_message(msg)

    await asyncio.to_thread(send)
    return True


def _set_auth_cookie(response: Response, request: Request, raw: str) -> None:
    secure = bool(os.environ.get("RENDER_EXTERNAL_HOSTNAME")) or request.url.scheme == "https" or request.headers.get("x-forwarded-proto", "").lower() == "https"
    response.set_cookie(
        "oh_session", raw, max_age=30 * 86400, httponly=True, secure=secure,
        samesite="lax", path="/",
    )


def _auth_user(request: Request):
    return getattr(request.state, "user", None)


@app.post("/api/auth/register")
async def auth_register(body: AuthCredentials, request: Request):
    if not auth_store.rate_limit_allow("register:" + body.email.strip().lower(), 5, 3600):
        raise HTTPException(429, "Demasiados intentos de registro. Probá más tarde.")
    try:
        user = auth_store.register_user(body.email, body.password)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    token = auth_store.issue_token(user["id"], "verify")
    verify_url = _auth_public_url(request) + "/api/auth/verify?" + urlencode({"token": token})
    sent = False
    try:
        sent = await _send_auth_email(
            user["email"], "Verificá tu correo — Blue",
            "Para verificar tu correo, abrí este enlace (válido por 24 horas):\n\n" + verify_url,
        )
    except Exception:
        sent = False
    raw, _ = auth_store.create_session(user["id"])
    response = JSONResponse({
        "ok": True, "user": user, "email_sent": sent,
        "verification_url": verify_url if os.environ.get("OSINT_AUTH_DEV_LINKS") == "1" else None,
        "message": "Cuenta creada. Verificá tu correo; después un administrador deberá aprobarla y asignarte un plan."
    })
    _set_auth_cookie(response, request, raw)
    return response


@app.post("/api/auth/guest")
def auth_guest(request: Request):
    client_host = request.client.host if request.client else "unknown"
    if not auth_store.rate_limit_allow("guest:" + client_host, 8, 3600):
        raise HTTPException(429, "Demasiadas sesiones de prueba. Intentá más tarde.")
    user = auth_store.create_guest_user()
    raw, _ = auth_store.create_session(user["id"])
    response = JSONResponse({"user": user, "message": "Entraste en modo invitado. Los casos quedan asociados a esta sesión."})
    _set_auth_cookie(response, request, raw)
    return response


@app.post("/api/auth/login")
def auth_login(body: AuthCredentials, request: Request):
    if not auth_store.rate_limit_allow("login:" + body.email.strip().lower(), 10, 900):
        raise HTTPException(429, "Demasiados intentos. Esperá 15 minutos.")
    user = auth_store.authenticate(body.email, body.password)
    if not user:
        raise HTTPException(401, "Correo o contraseña incorrectos.")
    raw, _ = auth_store.create_session(user["id"])
    response = JSONResponse({"ok": True, "user": user})
    _set_auth_cookie(response, request, raw)
    return response


@app.post("/api/auth/logout")
def auth_logout(request: Request):
    auth_store.revoke_session(request.cookies.get("oh_session"))
    response = JSONResponse({"ok": True})
    response.delete_cookie("oh_session", path="/", httponly=True, samesite="lax")
    return response


@app.get("/api/auth/me")
def auth_me(request: Request):
    user = _auth_user(request)
    return {"user": auth_store._public(user) if user else None}


@app.post("/api/auth/verification/resend")
async def auth_verification_resend(request: Request):
    user = _auth_user(request)
    if not user:
        raise HTTPException(401, "Iniciá sesión para reenviar la verificación.")
    if user.get("email_verified"):
        return {"ok": True, "message": "El correo ya está verificado."}
    if not auth_store.rate_limit_allow("verify:" + user["id"], 3, 3600):
        raise HTTPException(429, "Ya solicitaste varios enlaces. Probá nuevamente dentro de una hora.")
    token = auth_store.issue_token(user["id"], "verify")
    verify_url = _auth_public_url(request) + "/api/auth/verify?" + urlencode({"token": token})
    sent = False
    try:
        sent = await _send_auth_email(user["email"], "Verificá tu correo — Blue",
                                      "Abrí este enlace (válido por 24 horas):\n\n" + verify_url)
    except Exception:
        sent = False
    return {
        "ok": True, "email_sent": sent,
        "verification_url": verify_url if os.environ.get("OSINT_AUTH_DEV_LINKS") == "1" else None,
        "message": "Enlace enviado." if sent else "No se pudo enviar el correo. Revisá la configuración SMTP.",
    }


@app.get("/api/auth/verify")
def auth_verify(token: str):
    user_id = auth_store.consume_token(token, "verify")
    if not user_id:
        return RedirectResponse("/?verification=invalid", status_code=303)
    return RedirectResponse("/?verification=success", status_code=303)


@app.post("/api/auth/password/forgot")
async def auth_password_forgot(body: dict, request: Request):
    email = str(body.get("email") or "").strip().lower()
    if email and not auth_store.rate_limit_allow("reset:" + email, 5, 3600):
        raise HTTPException(429, "Demasiadas solicitudes. Probá más tarde.")
    user = auth_store.get_user_by_email(email) if email else None
    reset_url = None
    sent = False
    if user:
        token = auth_store.issue_token(user["id"], "reset")
        reset_url = _auth_public_url(request) + "/?reset=" + token
        try:
            sent = await _send_auth_email(
                user["email"], "Restablecer contraseña — Blue",
                "Para cambiar tu contraseña, abrí este enlace (válido por 24 horas):\n\n" + reset_url,
            )
        except Exception:
            sent = False
    result = {"ok": True, "message": "Si el correo existe, recibirás instrucciones."}
    if reset_url and os.environ.get("OSINT_AUTH_DEV_LINKS") == "1":
        result["reset_url"] = reset_url
        result["email_sent"] = sent
    return result


@app.post("/api/auth/password/reset")
def auth_password_reset(body: PasswordResetIn):
    try:
        ok = auth_store.reset_password(body.token, body.password)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    if not ok:
        raise HTTPException(400, "El enlace venció o ya fue utilizado.")
    return {"ok": True, "message": "Contraseña actualizada. Iniciá sesión nuevamente."}


@app.get("/api/auth/google")
def auth_google_start(request: Request):
    client_id = os.environ.get("GOOGLE_CLIENT_ID")
    if not client_id:
        raise HTTPException(503, "El acceso con Google todavía no está configurado.")
    state = secrets.token_urlsafe(32)
    redirect_uri = os.environ.get("GOOGLE_REDIRECT_URI") or (_auth_public_url(request) + "/api/auth/google/callback")
    params = {
        "client_id": client_id, "redirect_uri": redirect_uri, "response_type": "code",
        "scope": "openid email profile", "state": state, "prompt": "select_account",
    }
    response = RedirectResponse("https://accounts.google.com/o/oauth2/v2/auth?" + urlencode(params), status_code=302)
    secure = request.url.scheme == "https" or request.headers.get("x-forwarded-proto", "").lower() == "https"
    response.set_cookie("oh_oauth_state", state, max_age=600, httponly=True, secure=secure, samesite="lax", path="/")
    return response


@app.get("/api/auth/google/callback")
async def auth_google_callback(request: Request, code: str = "", state: str = "", error: str = ""):
    if error:
        return RedirectResponse("/?auth_error=google_cancelled", status_code=303)
    saved_state = request.cookies.get("oh_oauth_state") or ""
    if not state or not saved_state or not secrets.compare_digest(state, saved_state) or not code:
        raise HTTPException(400, "Validación OAuth no válida.")
    client_id, client_secret = os.environ.get("GOOGLE_CLIENT_ID"), os.environ.get("GOOGLE_CLIENT_SECRET")
    if not client_id or not client_secret:
        raise HTTPException(503, "El acceso con Google no está configurado.")
    redirect_uri = os.environ.get("GOOGLE_REDIRECT_URI") or (_auth_public_url(request) + "/api/auth/google/callback")
    import httpx
    async with httpx.AsyncClient(timeout=20) as client:
        token_response = await client.post(
            "https://oauth2.googleapis.com/token",
            data={"code": code, "client_id": client_id, "client_secret": client_secret,
                  "redirect_uri": redirect_uri, "grant_type": "authorization_code"},
        )
        if token_response.status_code != 200:
            raise HTTPException(401, "Google no pudo validar el inicio de sesión.")
        access_token = token_response.json().get("access_token")
        profile_response = await client.get(
            "https://www.googleapis.com/oauth2/v2/userinfo",
            headers={"Authorization": "Bearer " + str(access_token)},
        )
        if profile_response.status_code != 200:
            raise HTTPException(401, "No se pudo leer el perfil de Google.")
        profile = profile_response.json()
    try:
        user = auth_store.upsert_google_user(profile.get("email", ""), profile.get("id", ""), profile.get("verified_email", False))
    except ValueError as exc:
        raise HTTPException(403, str(exc)) from exc
    raw, _ = auth_store.create_session(user["id"])
    response = RedirectResponse("/", status_code=303)
    _set_auth_cookie(response, request, raw)
    response.delete_cookie("oh_oauth_state", path="/")
    return response


@app.get("/api/admin/users")
def admin_list_users():
    return {"users": auth_store.list_users()}


@app.patch("/api/admin/users/{user_id}")
def admin_update_user(user_id: str, body: AdminUserUpdate, request: Request):
    current = _auth_user(request)
    if user_id == current["id"] and (body.status in {"suspended", "rejected"} or body.role == "user"):
        raise HTTPException(400, "No podés revocar ni quitarte el rol de tu propia cuenta administradora.")
    if body.status == "approved" and not body.plan:
        raise HTTPException(400, "Asigná un plan manualmente antes de aprobar.")
    target = auth_store.get_user(user_id)
    if body.status == "approved" and target and not target.get("email_verified"):
        raise HTTPException(400, "La cuenta debe verificar su correo antes de aprobarse.")
    try:
        user = auth_store.update_user(
            user_id, status=body.status, role=body.role, plan=body.plan, admin_id=current["id"]
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    if not user:
        raise HTTPException(404, "Cuenta no encontrada.")
    return {"user": user}


class CaseIn(BaseModel):
    name: str = ""
    notes: str | None = None
    layout: dict | None = None


class EntityIn(BaseModel):
    value: str
    type: str | None = None
    parent: str | None = None
    rel: str | None = None
    attrs: dict | None = None


class EdgeIn(BaseModel):
    src: str
    dst: str
    label: str = "relacionado"


class IdsIn(BaseModel):
    ids: list[str]


class VerdictIn(BaseModel):
    verdict: str | None = None


class ManualCheckIn(BaseModel):
    site: str
    exists: bool


class _Collector:
    """Recoge los eventos de un cálculo síncrono para devolverlos en la respuesta HTTP."""

    def __init__(self, case_id: int):
        self.case_id = case_id
        self.entities: dict[str, dict] = {}

    def emit(self, ev: dict) -> None:
        if ev.get("type") == "entity" and ev.get("entity"):
            self.entities[ev["entity"]["id"]] = ev["entity"]


class ScanIn(BaseModel):
    entity_id: str
    modules: list[str] | None = None
    depth: int = 1
    preset: str | None = None


class DetectIn(BaseModel):
    value: str


class AnalyzeIn(BaseModel):
    ai: bool = False


def _case(case_id: int) -> dict:
    c = db.get_case(case_id)
    if not c:
        raise HTTPException(404, "Caso no encontrado")
    return c


@app.get("/healthz")
def healthz():
    return {"ok": True, "service": "Blue"}


@app.get("/api/meta")
def meta():
    from .engine import PRESETS
    return {
        "entity_types": ENTITY_TYPES,
        "modules": [
            {**m.meta(), "ready": all(settings.key(k) for k in m.keys)}
            for m in REGISTRY.values()
        ] + [
            {"name": "photo_match", "title": "Comparación de fotos de perfil", "description": "", "inputs": [],
             "keys": [], "optional_keys": [], "sources": [], "ready": True},
            {"name": "ai_verify", "title": "Verificación con IA", "description": "", "inputs": [],
             "keys": [], "optional_keys": [], "sources": [], "ready": True},
        ],
        "ai_ready": bool(settings.get("ai_base_url") and settings.get("ai_model")),
        "presets": {k: {"label": v["label"]} for k, v in PRESETS.items()},
    }


@app.post("/api/detect")
def detect(body: DetectIn):
    return {"type": detect_type(body.value)}


@app.get("/api/settings")
def get_settings():
    return settings.public()


@app.put("/api/settings")
def put_settings(body: dict):
    changes = dict(body)
    if "ai_base_url" in changes:
        if not isinstance(changes["ai_base_url"], str):
            raise HTTPException(400, "URL base de IA no válida")
        changes["ai_base_url"] = _validate_ai_base_url(changes["ai_base_url"])
    settings.update(changes)
    return settings.public()


@app.get("/api/cases")
def list_cases(request: Request):
    user = _auth_user(request)
    return db.list_cases() if user["role"] == "admin" else db.list_cases(owner_id=user["id"], include_unowned=False)


@app.post("/api/cases")
def create_case(body: CaseIn, request: Request):
    return db.create_case(body.name, owner_id=_auth_user(request)["id"])


@app.get("/api/cases/{case_id}")
def get_case(case_id: int):
    return {"case": _case(case_id), **db.graph(case_id)}


@app.patch("/api/cases/{case_id}")
def update_case(case_id: int, body: CaseIn):
    _case(case_id)
    return db.update_case(case_id, name=body.name or None, notes=body.notes, layout=body.layout)


@app.delete("/api/cases/{case_id}")
def delete_case(case_id: int):
    db.delete_case(case_id)
    return {"ok": True}


@app.post("/api/cases/{case_id}/entities")
def add_entity(case_id: int, body: EntityIn):
    _case(case_id)
    value = body.value.strip()
    if not value:
        raise HTTPException(400, "Valor vacío")
    etype = body.type or detect_type(value)
    if etype not in ENTITY_TYPES:
        raise HTTPException(400, "Tipo desconocido")
    parent = db.get_entity(case_id, body.parent) if body.parent else None
    ent, _ = db.upsert_entity(case_id, etype, value, body.attrs or {}, root=not parent)
    if parent:
        db.add_edge(case_id, parent["id"], ent["id"], body.rel or "relacionado", "manual")
    db.touch(case_id)
    return ent


@app.post("/api/cases/{case_id}/entities/delete")
def delete_entities(case_id: int, body: IdsIn):
    _case(case_id)
    n = db.delete_entities(case_id, body.ids[:20000])
    db.touch(case_id)
    return {"deleted": n}


@app.post("/api/cases/{case_id}/edges")
def add_manual_edge(case_id: int, body: EdgeIn):
    _case(case_id)
    label = " ".join(body.label.split())[:60] or "relacionado"
    if body.src == body.dst or not db.get_entity(case_id, body.src) or not db.get_entity(case_id, body.dst):
        raise HTTPException(400, "Entidades no válidas")
    db.add_edge(case_id, body.src, body.dst, label, "manual")
    db.touch(case_id)
    return {"src": body.src, "dst": body.dst, "label": label, "source": "manual"}


@app.post("/api/cases/{case_id}/edges/delete")
def delete_manual_edge(case_id: int, body: EdgeIn):
    _case(case_id)
    return {"ok": db.delete_edge(case_id, body.src, body.dst, body.label)}


@app.put("/api/cases/{case_id}/verdict/{eid:path}")
def set_verdict(case_id: int, eid: str, body: VerdictIn):
    _case(case_id)
    if body.verdict not in (None, "confirmada", "descartada"):
        raise HTTPException(400, "Veredicto no válido")
    ent = db.update_attrs(case_id, eid, {"_verdict": body.verdict}, replace=True)
    if not ent:
        raise HTTPException(404, "Entidad no encontrada")
    job = _Collector(case_id)
    score_identities(job)
    job.entities.setdefault(ent["id"], db.get_entity(case_id, ent["id"]))
    db.touch(case_id)
    return {"entities": list(job.entities.values())}


@app.post("/api/cases/{case_id}/manual-check/{eid:path}")
def manual_check(case_id: int, eid: str, body: ManualCheckIn):
    """Resultado de un sitio bloqueado que el usuario comprobó en su navegador."""
    _case(case_id)
    ent = db.get_entity(case_id, eid)
    if not ent or ent["type"] != "username":
        raise HTTPException(404, "Entidad no encontrada")
    a = ent["attrs"]
    if body.site == "*":
        out = db.update_attrs(case_id, eid, {"_bloq_sitios": {}, "_bloq_perfiles": []}, replace=True)
        return {"entities": [out], "edge": None}
    sites = dict(a.get("_bloq_sitios") or {})
    url = sites.pop(body.site, None)
    platforms = [p for p in a.get("_bloq_perfiles") or [] if p != body.site]
    if url is None and body.site in (a.get("_bloq_perfiles") or []):
        url = MANUAL_PROFILE_URLS.get(body.site, "").format(ent["value"]) or None
    out = [db.update_attrs(case_id, eid, {"_bloq_sitios": sites, "_bloq_perfiles": platforms}, replace=True)]
    edge = None
    if body.exists and url:
        acc, _ = db.upsert_entity(case_id, "account", url, {
            "Plataforma": body.site, "Usuario": ent["value"], "Verificación": "Comprobado a mano en el navegador",
            "_links": [["Abrir perfil", url]], "_fuentes": ["Comprobación manual"]}, pivot=False)
        db.add_edge(case_id, eid, acc["id"], "cuenta", "manual")
        edge = {"src": eid, "dst": acc["id"], "label": "cuenta", "source": "manual"}
        out.append(acc)
    db.touch(case_id)
    return {"entities": out, "edge": edge}


@app.delete("/api/cases/{case_id}/entities/{eid:path}")
def delete_entity(case_id: int, eid: str):
    db.delete_entity(case_id, eid)
    return {"ok": True}


@app.post("/api/cases/{case_id}/scan")
async def scan(case_id: int, body: ScanIn):
    _case(case_id)
    if not db.get_entity(case_id, body.entity_id):
        raise HTTPException(404, "Entidad no encontrada")
    job = engine.start_scan(case_id, body.entity_id, body.modules, body.depth, preset=body.preset)
    return {"job_id": job.id}


@app.post("/api/cases/{case_id}/read-accounts")
async def read_accounts(case_id: int):
    _case(case_id)
    return {"job_id": engine.start_batch(case_id, "account_page").id}


@app.post("/api/cases/{case_id}/analyze")
async def analyze(case_id: int, body: AnalyzeIn):
    _case(case_id)
    job = engine.start_analysis(case_id, body.ai)
    return {"job_id": job.id}


@app.get("/api/jobs/{job_id}/events")
async def job_events(job_id: str):
    job = engine.jobs.get(job_id)
    if not job:
        raise HTTPException(404, "Trabajo no encontrado")

    async def gen():
        async for ev in job.stream():
            if ev is None:
                yield ": ping\n\n"
            else:
                yield f"data: {json.dumps(ev, ensure_ascii=False, default=str)}\n\n"

    return StreamingResponse(gen(), media_type="text/event-stream", headers={"Cache-Control": "no-cache"})


@app.post("/api/jobs/{job_id}/cancel")
async def cancel_job(job_id: str):
    job = engine.jobs.get(job_id)
    if not job:
        raise HTTPException(404, "Trabajo no encontrado")
    cancelled = engine.cancel_job(job_id)
    return {"ok": True, "cancelled": cancelled}


@app.post("/api/cases/{case_id}/image")
async def upload_image(case_id: int, file: UploadFile = File(...)):
    _case(case_id)
    data = await file.read()
    if len(data) > 40 * 1024 * 1024:
        raise HTTPException(413, "Imagen demasiado grande (máx. 40 MB)")
    from .ingest import ingest_file
    try:
        res = ingest_file(case_id, file.filename or "imagen.png", data)
    except Exception as e:
        raise HTTPException(400, f"No se pudo leer la imagen: {e}") from e
    inner = res.get("result") or {}
    img = inner.get("entity") or (db.get_entity(case_id, inner["entity_id"]) if inner.get("entity_id") else None)
    return {"entity": img, **res}


@app.get("/api/cases/{case_id}/export")
def export_case(case_id: int):
    case = _case(case_id)
    payload = {"exported": time.strftime("%Y-%m-%d %H:%M:%S"), "case": case, **db.graph(case_id)}
    name = "".join(ch if ch.isalnum() else "_" for ch in case["name"])[:40] or "caso"
    return Response(
        json.dumps(payload, ensure_ascii=False, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="osint_{name}.json"'},
    )


MAX_IMPORT_BYTES = 25 * 1024 * 1024
MAX_IMPORT_ITEMS = 50000


@app.post("/api/import")
async def import_case(request: Request, file: UploadFile = File(...)):
    raw = await file.read(MAX_IMPORT_BYTES + 1)
    if len(raw) > MAX_IMPORT_BYTES:
        raise HTTPException(413, "Archivo demasiado grande (máx. 25 MB)")
    try:
        data = json.loads(raw)
    except ValueError as e:
        raise HTTPException(400, "JSON no válido") from e
    if not isinstance(data, dict) or not isinstance(data.get("case"), dict):
        raise HTTPException(400, "Archivo de caso no válido")
    src_case = data["case"]
    raw_entities = data.get("entities", [])
    raw_edges = data.get("edges", [])
    if not isinstance(raw_entities, list) or not isinstance(raw_edges, list):
        raise HTTPException(400, "Formato de entidades o aristas no válido")
    if len(raw_entities) > MAX_IMPORT_ITEMS or len(raw_edges) > MAX_IMPORT_ITEMS:
        raise HTTPException(400, f"El archivo supera el máximo de {MAX_IMPORT_ITEMS} elementos")

    validated_entities: list[tuple[str, str, dict, bool, bool, str | None]] = []
    for e in raw_entities:
        if not isinstance(e, dict):
            raise HTTPException(400, "Entidad mal formada en el archivo")
        etype = e.get("type")
        val = e.get("value")
        attrs = e.get("attrs") or {}
        if not isinstance(etype, str) or etype not in ENTITY_TYPES:
            raise HTTPException(400, f"Tipo de entidad no válido: {etype}")
        if not isinstance(val, str) or not val.strip() or len(val) > 4096:
            raise HTTPException(400, "Valor de entidad vacío o demasiado largo")
        if not isinstance(attrs, dict):
            raise HTTPException(400, "Atributos de entidad no válidos")
        orig_id = e.get("id") if isinstance(e.get("id"), str) else None
        validated_entities.append((etype, val, attrs, bool(e.get("root", False)), bool(e.get("pivot", True)), orig_id))

    with db.batch():
        case_name = str(src_case.get("name") or "Importado").strip()[:120] or "Importado"
        case = db.create_case(case_name + " (importado)", owner_id=_auth_user(request)["id"])
        id_map: dict[str, str] = {}
        valid_ids: set[str] = set()
        for etype, val, attrs, is_root, is_pivot, orig_id in validated_entities:
            ent, _ = db.upsert_entity(case["id"], etype, val, attrs, root=is_root, pivot=is_pivot)
            valid_ids.add(ent["id"])
            id_map[ent["id"]] = ent["id"]
            if orig_id:
                id_map[orig_id] = ent["id"]

        for ed in raw_edges:
            if not isinstance(ed, dict):
                raise HTTPException(400, "Arista mal formada en el archivo")
            raw_src = ed.get("src")
            raw_dst = ed.get("dst")
            if not isinstance(raw_src, str) or not isinstance(raw_dst, str):
                raise HTTPException(400, "Arista con identificadores no válidos")
            src = id_map.get(raw_src)
            dst = id_map.get(raw_dst)
            if not src or not dst or src not in valid_ids or dst not in valid_ids:
                raise HTTPException(400, "Arista apunta a una entidad inexistente en el caso")
            if src == dst:
                continue
            label = " ".join(str(ed.get("label") or "relacionado").split())[:60] or "relacionado"
            source = str(ed.get("source") or "import").strip()[:60] or "import"
            db.add_edge(case["id"], src, dst, label, source)

        if isinstance(src_case.get("notes"), str) and src_case["notes"]:
            db.update_case(case["id"], notes=src_case["notes"][:200000])
        if isinstance(src_case.get("layout"), dict):
            db.update_case(case["id"], layout=src_case["layout"])
    return case


@app.get("/")
def index(request: Request):
    user = auth_store.session_user(request.cookies.get("oh_session"))
    if not user or user.get("status") != "approved" or not user.get("email_verified"):
        auth_html = (WEB_DIR / "auth.html").read_text(encoding="utf-8")
        response = Response(auth_html, media_type="text/html", headers={"Cache-Control": "no-store"})
        return response
    html = (WEB_DIR / "index.html").read_text(encoding="utf-8")
    for asset in ("app.js", "panels.js", "lab.js", "style.css", "i18n.js", "i18n-en.js"):
        version = int((WEB_DIR / asset).stat().st_mtime)
        html = html.replace(f'"{asset}"', f'"{asset}?v={version}"')
    meta_tag = f'  <meta name="osint-token" content="{user["csrf_token"]}">\n</head>'
    html = html.replace("</head>", meta_tag, 1)
    return Response(html, media_type="text/html", headers={"Cache-Control": "no-store"})


@app.get("/admin")
def admin_page(request: Request):
    user = auth_store.session_user(request.cookies.get("oh_session"))
    if not user or user.get("role") != "admin" or user.get("status") != "approved" or not user.get("email_verified"):
        raise HTTPException(403, "Acceso exclusivo para administradores.")
    html = (WEB_DIR / "admin.html").read_text(encoding="utf-8").replace("__CSRF__", user["csrf_token"])
    return Response(html, media_type="text/html", headers={"Cache-Control": "no-store"})


@app.middleware("http")
async def revalidate_static(request: Request, call_next):
    path = request.url.path
    raw_session = request.cookies.get("oh_session")
    user = auth_store.session_user(raw_session)
    request.state.user = user
    if path.startswith("/api/auth/"):
        response = await call_next(request)
    elif path.startswith("/api/"):
        if not user:
            return JSONResponse({"detail": "Iniciá sesión para continuar."}, status_code=401)
        if user.get("status") != "approved" or not user.get("email_verified"):
            return JSONResponse({"detail": "Tu cuenta todavía no está habilitada. Verificá el correo y esperá la aprobación del administrador."}, status_code=403)
        if path.startswith("/api/admin/") and user.get("role") != "admin":
            return JSONResponse({"detail": "Acceso exclusivo para administradores."}, status_code=403)
        if request.method in STATE_CHANGING_METHODS and (path in {"/api/settings", "/api/sites/ignore", "/api/health/canaries", "/api/search/image"} or path.startswith("/api/opsec/rules")) and user.get("role") != "admin":
            return JSONResponse({"detail": "Esta operación global está reservada al administrador."}, status_code=403)
        if path in {"/api/settings"} and user.get("role") != "admin":
            return JSONResponse({"detail": "La configuración global está reservada al administrador."}, status_code=403)
        if path.startswith("/api/cases/"):
            match = re.match(r"^/api/cases/(\d+)(?:/|$)", path)
            if match:
                case = db.get_case(int(match.group(1)))
                if not case or (case.get("owner_id") != user["id"] and user.get("role") != "admin"):
                    return JSONResponse({"detail": "Caso no encontrado."}, status_code=404)
        if path.startswith("/api/jobs/"):
            job_id = path.split("/")[3] if len(path.split("/")) > 3 else ""
            job = engine.jobs.get(job_id)
            if job:
                case = db.get_case(job.case_id)
                if not case or (case.get("owner_id") != user["id"] and user.get("role") != "admin"):
                    return JSONResponse({"detail": "Trabajo no encontrado."}, status_code=404)
        if request.method in STATE_CHANGING_METHODS:
            token = request.headers.get("x-osint-token") or ""
            expected = user.get("csrf_token") or ""
            if not token or not expected or not secrets.compare_digest(token, expected):
                return JSONResponse({"detail": "Token de sesión no válido o ausente."}, status_code=403)
        response = await call_next(request)
    else:
        response = await call_next(request)
    if not path.startswith(("/api/", "/vendor/")):
        response.headers.setdefault("Cache-Control", "no-store")
    return response


@app.get("/api/health/canaries")
def get_canaries():
    from .canaries import load_broken_report
    return load_broken_report()


@app.post("/api/health/canaries")
async def run_canaries(limit: int = 30):
    from .canaries import run_canary_checks
    return await run_canary_checks(limit=limit)



class MergeIn(BaseModel):
    source_case_id: int


class EntityMetaIn(BaseModel):
    notes: str | None = None
    tags: list[str] | None = None
    color: str | None = None


class CompareIn(BaseModel):
    a: str
    b: str


class EmailHeadersIn(BaseModel):
    raw: str


class DatasetQueryIn(BaseModel):
    q: str
    file: str | None = None
    limit: int = 50


@app.get("/api/search/global")
def global_search(request: Request, q: str = "", limit: int = 100):
    user = _auth_user(request)
    return {"results": db.global_search(q, limit=limit) if user["role"] == "admin" else db.global_search(q, limit=limit, owner_id=user["id"], include_unowned=False)}


class IgnoreSiteIn(BaseModel):
    site: str


@app.get("/api/sites/ignore")
def list_ignored_sites():
    from .modules.username import _load_ignored_sites
    return {"ignored": sorted(_load_ignored_sites())}


@app.post("/api/sites/ignore")
def post_ignore_site(body: IgnoreSiteIn):
    from .modules.username import ignore_site
    return {"ignored": ignore_site(body.site.strip())}


class ImageHitsIn(BaseModel):
    entity_id: str
    urls: list[str]
    engine: str = "Búsqueda inversa"


@app.get("/api/cases/{case_id}/image-file/{sha256}")
def get_case_image_file(case_id: int, sha256: str):
    from fastapi.responses import FileResponse
    from .image_search import find_case_image_file
    _case(case_id)
    p = find_case_image_file(case_id, sha256)
    if not p:
        raise HTTPException(404, "Imagen no encontrada")
    return FileResponse(p)


@app.post("/api/search/image")
async def search_image_global(file: UploadFile = File(...), max_dist: int = 12):
    from .image_search import search_similar_images_global
    data = await file.read()
    if len(data) > 40 * 1024 * 1024:
        raise HTTPException(413, "Imagen demasiado grande (máx. 40 MB)")
    return search_similar_images_global(data, max_dist=max_dist)


@app.post("/api/search/image/web")
async def search_image_web(file: UploadFile = File(...)):
    from .image_search import web_reverse_image_search
    data = await file.read()
    if len(data) > 20 * 1024 * 1024:
        raise HTTPException(413, "Imagen demasiado grande (máx. 20 MB)")
    return await web_reverse_image_search(data, file.filename or "image.png")


@app.post("/api/cases/{case_id}/image-hits")
def post_image_hits(case_id: int, body: ImageHitsIn):
    from .image_search import add_reverse_image_hits
    _case(case_id)
    if not db.get_entity(case_id, body.entity_id):
        raise HTTPException(404, "Entidad no encontrada")
    return add_reverse_image_hits(case_id, body.entity_id, body.urls, body.engine)


@app.post("/api/cases/{case_id}/merge")
def merge_cases(case_id: int, body: MergeIn, request: Request):
    target = _case(case_id)
    source = _case(body.source_case_id)
    user = _auth_user(request)
    if user["role"] != "admin" and (target.get("owner_id") != user["id"] or source.get("owner_id") != user["id"]):
        raise HTTPException(404, "Caso no encontrado.")
    return db.merge_cases(case_id, body.source_case_id)


@app.get("/api/cases/{case_id}/entities/{eid:path}/history")
def entity_history(case_id: int, eid: str):
    _case(case_id)
    return {"history": db.get_entity_history(case_id, eid)}


@app.put("/api/cases/{case_id}/entities/{eid:path}/meta")
def set_entity_meta(case_id: int, eid: str, body: EntityMetaIn):
    _case(case_id)
    return db.set_entity_meta(case_id, eid, notes=body.notes, tags=body.tags, color=body.color)


@app.get("/api/cases/{case_id}/intel/graph")
def intel_graph(case_id: int):
    _case(case_id)
    from .graph_intel import analyze_graph
    return analyze_graph(case_id)


@app.get("/api/cases/{case_id}/intel/path")
def intel_path(case_id: int, src: str, dst: str):
    _case(case_id)
    from .graph_intel import shortest_path
    return shortest_path(case_id, src, dst)


@app.get("/api/cases/{case_id}/intel/heatmap")
def intel_heatmap(case_id: int):
    _case(case_id)
    from .graph_intel import activity_heatmap
    return activity_heatmap(case_id)


@app.post("/api/cases/{case_id}/compare")
def compare_entities_ep(case_id: int, body: CompareIn):
    _case(case_id)
    from .graph_intel import compare_entities
    return compare_entities(case_id, body.a, body.b)


@app.post("/api/cases/{case_id}/upload")
async def universal_upload(case_id: int, file: UploadFile = File(...)):
    _case(case_id)
    data = await file.read()
    if len(data) > 100 * 1024 * 1024:
        raise HTTPException(413, "Archivo demasiado grande (máx 100 MB)")
    from .ingest import ingest_file
    return ingest_file(case_id, file.filename or "upload.bin", data)


@app.post("/api/cases/{case_id}/email-headers")
def email_headers_ep(case_id: int, body: EmailHeadersIn):
    _case(case_id)
    from .ingest import parse_email_headers
    return parse_email_headers(case_id, body.raw)


@app.get("/api/cases/{case_id}/export/{fmt}")
async def export_case_ep(case_id: int, fmt: str):
    c = _case(case_id)
    if fmt.lower() == "pdf":
        from .browser_engine import render_pdf
        g = db.graph(case_id)
        rows = "".join(f"<tr><td>{e['type']}</td><td>{e['label']}</td></tr>" for e in g["entities"][:200])
        html = f"<html><body><h1>{c['name']}</h1><table border='1'>{rows}</table></body></html>"
        pdf_bytes = await render_pdf(html)
        if pdf_bytes:
            return Response(content=pdf_bytes, media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="case_{case_id}.pdf"'})
        return Response(content=html.encode("utf-8"), media_type="text/html", headers={"Content-Disposition": f'attachment; filename="case_{case_id}.html"'})
    from .exports import export_case_format
    try:
        payload, media_type, fname = export_case_format(case_id, fmt)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    return Response(
        content=payload,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )


@app.get("/api/datasets")
def list_datasets_ep():
    from .datasets import list_datasets
    return {"datasets": list_datasets()}


@app.post("/api/datasets/query")
def query_datasets_ep(body: DatasetQueryIn):
    from .datasets import query_datasets
    return {"results": query_datasets(body.q, filename=body.file, limit=body.limit)}


@app.get("/api/cases/{case_id}/evidence")
def list_evidence_ep(case_id: int):
    _case(case_id)
    return {"evidence": db.list_evidence(case_id)}


@app.post("/api/cases/{case_id}/evidence/stamp/{ev_id}")
async def stamp_evidence_ep(case_id: int, ev_id: int):
    _case(case_id)
    from .evidence import stamp_evidence
    return await stamp_evidence(case_id, ev_id)


@app.get("/api/cases/{case_id}/evidence/verify/{ev_id}")
def verify_evidence_ep(case_id: int, ev_id: int):
    _case(case_id)
    from .evidence import verify_evidence
    return verify_evidence(case_id, ev_id)


@app.get("/api/cases/{case_id}/evidence/file/{ev_id}")
def download_evidence_ep(case_id: int, ev_id: int):
    _case(case_id)
    ev = db.get_evidence(case_id, ev_id)
    if not ev:
        raise HTTPException(404, "Evidencia no encontrada")
    from .evidence import evidence_path
    p = evidence_path(case_id, ev["filename"])
    if not p.exists():
        raise HTTPException(404, "Archivo no encontrado en disco")
    return Response(
        content=p.read_bytes(),
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{ev["filename"]}"'},
    )



class AiChatIn(BaseModel):
    message: str
    history: list[dict] = []


class AiNerIn(BaseModel):
    apply: bool = False


class CaptureIn(BaseModel):
    entity_id: str = ""
    url: str


class WatchlistIn(BaseModel):
    enabled: bool = True
    interval_hours: float = 24.0


@app.get("/api/system/status")
def system_status_ep():
    from .local_ai import local_ai_status
    return local_ai_status()


@app.post("/api/cases/{case_id}/ai/chat")
async def ai_chat_ep(case_id: int, body: AiChatIn):
    _case(case_id)
    from .local_ai import ai_chat
    return await ai_chat(case_id, body.message, body.history)


@app.post("/api/cases/{case_id}/ai/suggest")
async def ai_suggest_ep(case_id: int):
    _case(case_id)
    from .local_ai import ai_suggest
    return await ai_suggest(case_id)


@app.post("/api/cases/{case_id}/ai/ner")
async def ai_ner_ep(case_id: int, body: AiNerIn):
    _case(case_id)
    from .local_ai import ai_ner
    return await ai_ner(case_id, apply=body.apply)


@app.post("/api/cases/{case_id}/transcribe")
async def transcribe_ep(case_id: int, file: UploadFile = File(...)):
    _case(case_id)
    import os, tempfile
    from pathlib import Path
    from .local_ai import transcribe_media
    from .ingest import _extract_iocs

    data = await file.read()
    with tempfile.NamedTemporaryFile(suffix=Path(file.filename or "audio.mp3").suffix, delete=False) as tf:
        tf.write(data)
        tmp_path = tf.name
    try:
        res = transcribe_media(tmp_path)
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
    if res.get("ok") and res.get("text"):
        ent, _ = db.upsert_entity(case_id, "document", f"Transcripción: {file.filename}", {"Texto": res["text"][:4000]}, pivot=False)
        _extract_iocs(case_id, ent["id"], res["text"])
        res["entity_id"] = ent["id"]
    return res


@app.post("/api/cases/{case_id}/capture")
async def capture_ep(case_id: int, body: CaptureIn):
    _case(case_id)
    from .browser_engine import capture_url
    return await capture_url(case_id, body.entity_id, body.url)


@app.get("/api/watchlists")
def list_watchlists_ep(request: Request):
    user = _auth_user(request)
    return {"watchlists": db.list_watchlists() if user["role"] == "admin" else db.list_watchlists(owner_id=user["id"], include_unowned=False)}


@app.put("/api/cases/{case_id}/watchlist")
def upsert_watchlist_ep(case_id: int, body: WatchlistIn):
    _case(case_id)
    return db.upsert_watchlist(case_id, interval_hours=body.interval_hours, enabled=body.enabled)


@app.post("/api/cases/{case_id}/watchlist/run")
async def run_watchlist_ep(case_id: int):
    _case(case_id)
    return await watchlist_mgr.run_now(case_id)




class StylometryIn(BaseModel):
    unknown_text: str
    candidates: list[dict]


class SolarIn(BaseModel):
    lat: float
    lon: float
    date: str
    tz_offset: float = -3.0
    shadow_azimuth: float | None = None
    shadow_ratio: float | None = None
    year_scan_time: str | None = None


class WeatherIn(BaseModel):
    lat: float
    lon: float
    date: str


class OsmCluesIn(BaseModel):
    clues: list[str]
    place: str = ""
    lat: float | None = None
    lon: float | None = None
    search_radius_km: float = 8.0
    max_dist_m: int = 200


class PlotGeoIn(BaseModel):
    name: str
    lat: float
    lon: float
    note: str = ""


class AchIn(BaseModel):
    hypotheses: list[dict]
    evidences: list[dict]
    ratings: dict = {}


class VaultPassIn(BaseModel):
    password: str


class OpsecRuleIn(BaseModel):
    name: str
    pattern: str
    kind: str = "regex"
    severity: str = "media"


@app.post("/api/lab/image-forensics")
async def lab_image_forensics(file: UploadFile = File(...), ela_quality: int = 90):
    from .forensics_img import analyze_image_forensics
    data = await file.read()
    if len(data) > 40 * 1024 * 1024:
        raise HTTPException(413, "Imagen demasiado grande (máx. 40 MB)")
    try:
        return analyze_image_forensics(data, file.filename or "imagen", ela_quality=ela_quality)
    except Exception as exc:
        raise HTTPException(400, f"No se pudo analizar la imagen: {exc}") from exc


@app.post("/api/lab/doc-forensics")
async def lab_doc_forensics(file: UploadFile = File(...)):
    from .forensics_doc import inspect_document_forensics
    data = await file.read()
    if len(data) > 50 * 1024 * 1024:
        raise HTTPException(413, "Archivo demasiado grande (máx. 50 MB)")
    return inspect_document_forensics(file.filename or "documento", data)


@app.post("/api/lab/doc-diff")
async def lab_doc_diff(file_a: UploadFile = File(...), file_b: UploadFile = File(...)):
    from .forensics_doc import diff_documents
    da, db_bytes = await file_a.read(), await file_b.read()
    return diff_documents(file_a.filename or "A", da, file_b.filename or "B", db_bytes)


@app.post("/api/lab/stylometry")
def lab_stylometry(body: StylometryIn):
    from .forensics_doc import stylometry_analyze
    return stylometry_analyze(body.unknown_text, body.candidates)


@app.post("/api/lab/geoint/solar")
def lab_geoint_solar(body: SolarIn):
    from .geoint import chronolocate_solar, chronolocate_year_dates
    res = chronolocate_solar(body.lat, body.lon, body.date, body.tz_offset, body.shadow_azimuth, body.shadow_ratio)
    if body.year_scan_time and (body.shadow_azimuth is not None or body.shadow_ratio is not None):
        res["year_matches"] = chronolocate_year_dates(
            body.lat, body.lon, body.year_scan_time, body.tz_offset, body.shadow_azimuth, body.shadow_ratio
        ).get("best_dates", [])
    return res


@app.post("/api/lab/geoint/weather")
async def lab_geoint_weather(body: WeatherIn):
    from .geoint import historical_weather
    return await historical_weather(body.lat, body.lon, body.date)


@app.post("/api/lab/geoint/osm")
async def lab_geoint_osm(body: OsmCluesIn):
    from .geoint import osm_visual_triangulate
    return await osm_visual_triangulate(
        body.clues, body.place, body.lat, body.lon, body.search_radius_km, body.max_dist_m
    )


@app.post("/api/cases/{case_id}/geoint/plot")
def plot_geoint_location(case_id: int, body: PlotGeoIn):
    _case(case_id)
    ent, _ = db.upsert_entity(
        case_id,
        "location",
        body.name or f"{body.lat}, {body.lon}",
        {
            "_lat": body.lat,
            "_lon": body.lon,
            "Nota GEOINT": body.note or "Triangulación GEOINT",
            "_links": [
                ["Google Maps", f"https://www.google.com/maps?q={body.lat},{body.lon}"],
                ["Street View", f"https://www.google.com/maps/@?api=1&map_action=pano&viewpoint={body.lat},{body.lon}"],
            ],
            "_fuentes": ["GEOINT Lab"],
        },
        pivot=False,
    )
    db.touch(case_id)
    return {"entity": ent}


@app.get("/api/cases/{case_id}/ach")
def get_ach_ep(case_id: int):
    from .intel_advanced import evaluate_ach, seed_ach_from_case
    _case(case_id)
    saved = db.get_ach(case_id)
    if not saved:
        saved = db.save_ach(case_id, seed_ach_from_case(case_id))
    return {"matrix": saved, "eval": evaluate_ach(saved)}


@app.put("/api/cases/{case_id}/ach")
def save_ach_ep(case_id: int, body: AchIn):
    from .intel_advanced import evaluate_ach
    _case(case_id)
    saved = db.save_ach(case_id, body.model_dump())
    return {"matrix": saved, "eval": evaluate_ach(saved)}


@app.post("/api/cases/{case_id}/ach/seed")
def seed_ach_ep(case_id: int):
    from .intel_advanced import evaluate_ach, seed_ach_from_case
    _case(case_id)
    saved = db.save_ach(case_id, seed_ach_from_case(case_id))
    return {"matrix": saved, "eval": evaluate_ach(saved)}


@app.post("/api/lab/finint")
async def lab_finint(
    request: Request,
    file: UploadFile = File(...),
    smurf_threshold: float = 10000.0,
    case_id: int | None = None,
    import_to_case: bool = False,
):
    from .intel_advanced import analyze_financial_csv
    raw = (await file.read()).decode("utf-8", "ignore")
    if import_to_case and case_id is not None:
        target = _case(case_id)
        user = _auth_user(request)
        if user["role"] != "admin" and target.get("owner_id") != user["id"]:
            raise HTTPException(404, "Caso no encontrado.")
    return analyze_financial_csv(raw, smurf_threshold=smurf_threshold, case_id=case_id, import_to_case=import_to_case)


@app.get("/api/cases/{case_id}/intel/fuzzy")
def intel_fuzzy_ep(case_id: int, threshold: float = 0.78):
    from .intel_advanced import find_fuzzy_duplicates
    _case(case_id)
    return find_fuzzy_duplicates(case_id, threshold=max(0.5, min(0.99, threshold)))


@app.get("/api/cases/{case_id}/intel/copresence")
def intel_copresence_ep(case_id: int, window_hours: float = 48.0, radius_km: float = 35.0):
    from .intel_advanced import analyze_copresence
    _case(case_id)
    return analyze_copresence(case_id, window_hours=window_hours, radius_km=radius_km)


@app.get("/api/cases/{case_id}/opsec/redact")
def opsec_redact_ep(case_id: int):
    from .opsec import export_redacted_case
    _case(case_id)
    return export_redacted_case(case_id)


@app.post("/api/cases/{case_id}/opsec/vault-encrypt")
def opsec_vault_encrypt(case_id: int, body: VaultPassIn):
    from .opsec import encrypt_case_vault
    _case(case_id)
    try:
        blob, fname = encrypt_case_vault(case_id, body.password)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return Response(
        blob,
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )


@app.post("/api/opsec/vault-decrypt")
async def opsec_vault_decrypt(file: UploadFile = File(...), password: str = Form("")):
    from .opsec import decrypt_case_vault
    data = await file.read()
    try:
        case = decrypt_case_vault(data, password)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return case


@app.get("/api/opsec/rules")
def list_opsec_rules_ep():
    return {"rules": db.list_opsec_rules()}


@app.post("/api/opsec/rules")
def add_opsec_rule_ep(body: OpsecRuleIn):
    if not body.name.strip() or not body.pattern.strip():
        raise HTTPException(400, "Nombre y patrón son obligatorios")
    return db.add_opsec_rule(body.name, body.pattern, body.kind, body.severity)


@app.delete("/api/opsec/rules/{rule_id}")
def delete_opsec_rule_ep(rule_id: int):
    return {"ok": db.delete_opsec_rule(rule_id)}


@app.post("/api/cases/{case_id}/opsec/scan-rules")
def scan_opsec_rules_ep(case_id: int):
    from .opsec import scan_case_with_rules
    _case(case_id)
    return scan_case_with_rules(case_id)


class DecodeIdIn(BaseModel):
    value: str


@app.post("/api/lab/decode-id")
def lab_decode_id_ep(body: DecodeIdIn):
    from .forensics_ids import decode_forensic_id
    return decode_forensic_id(body.value)


@app.get("/api/cases/{case_id}/dossier")
def get_case_dossier_ep(case_id: int):
    from .dossier import build_case_dossier
    _case(case_id)
    return build_case_dossier(case_id)



@app.get("/link-intel")
def link_intel_page(request: Request):
    user = _auth_user(request)
    response = None
    if not user:
        user = auth_store.create_guest_user()
        raw, csrf_token = auth_store.create_session(user["id"])
        user["csrf_token"] = csrf_token
        response = Response(
            (WEB_DIR / "link-intel.html").read_text(encoding="utf-8").replace("__CSRF__", user["csrf_token"]),
            media_type="text/html",
            headers={"Cache-Control": "no-store"},
        )
        _set_auth_cookie(response, request, raw)
        return response
    if user.get("status") != "approved" or not user.get("email_verified"):
        raise HTTPException(403, "Tu cuenta todavía no está habilitada para usar el generador de enlaces.")
    page = (WEB_DIR / "link-intel.html").read_text(encoding="utf-8").replace("__CSRF__", user["csrf_token"])
    return Response(page, media_type="text/html", headers={"Cache-Control": "no-store"})


@app.post("/api/link-intel")
def link_intel_create(body: LinkIntelCreateIn, request: Request):
    user = _auth_user(request)
    try:
        item = link_intel.create_link(user["id"], body.target_url)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    base = (os.environ.get("OSINT_PUBLIC_URL") or str(request.base_url)).rstrip("/")
    return {**item, "url": base + "/l/" + item["token"]}


@app.get("/api/link-intel")
def link_intel_list(request: Request):
    return {"links": link_intel.list_links(_auth_user(request)["id"])}


@app.get("/api/link-intel/{link_id}/visits")
def link_intel_visits(link_id: int, request: Request):
    rows = link_intel.list_visits(_auth_user(request)["id"], link_id)
    if rows is None:
        raise HTTPException(404, "Enlace no encontrado.")
    for row in rows:
        try:
            address = ipaddress.ip_address(row.get("ip", ""))
            prefix = 24 if address.version == 4 else 48
            row["ip"] = str(ipaddress.ip_network(f"{address}/{prefix}", strict=False).network_address) + ("/24" if address.version == 4 else "/48")
        except ValueError:
            row["ip"] = "No disponible"
    return {"visits": rows}


class _PreviewParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.meta = {}
        self.page_title = False
        self.title_parts = []

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if tag.lower() == "meta":
            key = (values.get("property") or values.get("name") or "").lower()
            content = values.get("content", "").strip()
            if key and content and key not in self.meta:
                self.meta[key] = content
        elif tag.lower() == "title":
            self.page_title = True

    def handle_endtag(self, tag):
        if tag.lower() == "title":
            self.page_title = False

    def handle_data(self, data):
        if self.page_title:
            self.title_parts.append(data)


def _public_preview_host(url: str) -> None:
    parsed = urlparse(url)
    host = parsed.hostname or ""
    if parsed.scheme not in {"http", "https"} or not host or parsed.username or parsed.password:
        raise ValueError("URL no válida")
    try:
        addresses = {ipaddress.ip_address(host)}
    except ValueError:
        try:
            addresses = {ipaddress.ip_address(item[4][0]) for item in socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)}
        except OSError as exc:
            raise ValueError("No se pudo resolver el dominio") from exc
    if not addresses or any(not address.is_global for address in addresses):
        raise ValueError("Destino no público")


async def _link_preview(target_url: str) -> dict:
    current = target_url
    headers = {"User-Agent": "Mozilla/5.0 (compatible; LinkPreview/1.0)", "Accept": "text/html,application/xhtml+xml"}
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(7.0), follow_redirects=False, headers=headers) as client:
            for _ in range(6):
                _public_preview_host(current)
                async with client.stream("GET", current) as response:
                    if response.status_code in {301, 302, 303, 307, 308}:
                        location = response.headers.get("location")
                        if not location:
                            break
                        current = urljoin(current, location)
                        continue
                    content_type = response.headers.get("content-type", "").lower()
                    if response.status_code >= 400 or "text/html" not in content_type:
                        break
                    chunks = []
                    size = 0
                    async for chunk in response.aiter_bytes():
                        size += len(chunk)
                        if size > 1024 * 1024:
                            break
                        chunks.append(chunk)
                    parser = _PreviewParser()
                    parser.feed(b"".join(chunks).decode(response.encoding or "utf-8", "replace"))
                    meta = parser.meta
                    title = meta.get("og:title") or meta.get("twitter:title") or " ".join(parser.title_parts).strip() or urlparse(target_url).hostname
                    description = meta.get("og:description") or meta.get("description") or meta.get("twitter:description") or ""
                    image_url = meta.get("og:image") or meta.get("og:image:secure_url") or meta.get("twitter:image") or ""
                    return {
                        "title": title[:300],
                        "description": description[:500],
                        "image": urljoin(current, image_url) if image_url else "",
                        "site_name": meta.get("og:site_name") or urlparse(target_url).hostname or "",
                    }
    except Exception:
        pass
    return {"title": urlparse(target_url).hostname or "Sitio original", "description": "", "image": "", "site_name": urlparse(target_url).hostname or ""}


async def _enrich_link_visit_ip(visit_id: int, ip: str) -> None:
    try:
        address = ipaddress.ip_address(ip)
        if not address.is_global:
            link_intel.update_visit_geo(visit_id, {"geo_status": "non_public"})
            return

        async with httpx.AsyncClient(
            timeout=httpx.Timeout(5.0),
            follow_redirects=False,
            headers={"Accept": "application/json", "User-Agent": "Blue-LinkAnalytics/2.0"},
        ) as client:
            response = await client.get(
                "https://ipwho.is/" + str(address),
                params={"fields": "success,country,region,city,postal,timezone,connection,latitude,longitude"},
            )
            response.raise_for_status()
            data = response.json()
            if data.get("success") and (data.get("country") or data.get("city")):
                connection = data.get("connection") or {}
                timezone_data = data.get("timezone") or {}
                geo = {
                    "country": data.get("country"),
                    "region": data.get("region"),
                    "city": data.get("city"),
                    "postal_code": data.get("postal"),
                    "timezone": timezone_data.get("id") if isinstance(timezone_data, dict) else timezone_data,
                    "isp": connection.get("isp"),
                    "organization": connection.get("org"),
                    "asn": connection.get("asn"),
                    "latitude": data.get("latitude"),
                    "longitude": data.get("longitude"),
                    "geo_status": "available",
                    "geo_source": "ipwho.is",
                }
                link_intel.update_visit_geo(visit_id, geo)
                return
    except Exception:
        pass

    try:
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(5.0),
            follow_redirects=False,
            headers={"Accept": "application/json", "User-Agent": "Blue-LinkAnalytics/2.0"},
        ) as client:
            response = await client.get("https://ipapi.co/" + str(address) + "/json/")
            response.raise_for_status()
            data = response.json()
        if data.get("error") or not (data.get("country_name") or data.get("country_code")):
            raise ValueError("Proveedor sin datos geográficos")
        link_intel.update_visit_geo(visit_id, {
            "country": data.get("country_name") or data.get("country_code"),
            "region": data.get("region"),
            "city": data.get("city"),
            "postal_code": data.get("postal"),
            "timezone": data.get("timezone"),
            "isp": data.get("org"),
            "organization": data.get("org"),
            "asn": data.get("asn"),
            "latitude": data.get("latitude"),
            "longitude": data.get("longitude"),
            "geo_status": "available",
            "geo_source": "ipapi.co",
        })
    except Exception:
        try:
            link_intel.update_visit_geo(visit_id, {"geo_status": "unavailable", "geo_source": ""})
        except Exception:
            pass

async def _enrich_link_visit_network(visit_id: int, ip: str) -> None:
    try:
        address = ipaddress.ip_address(ip)
        if not address.is_global:
            link_intel.update_visit_network(visit_id, {"threat_source": "IP privada o reservada"})
            return

        headers = {"Accept": "application/json", "User-Agent": "Blue-LinkAnalytics/2.2"}
        timeout = httpx.Timeout(6.0)
        merged = {}
        sources = []
        api_key = os.environ.get("IPAPI_IS_API_KEY") or os.environ.get("IP_API_KEY") or ""
        auth_headers = dict(headers)
        if api_key:
            auth_headers["Authorization"] = "Bearer " + api_key.strip()

        async with httpx.AsyncClient(timeout=timeout, follow_redirects=False, headers=headers) as client:
            try:
                response = await client.get("https://api.ipapi.is/", params={"q": str(address)}, headers=auth_headers)
                response.raise_for_status()
                data = response.json()
                if isinstance(data, dict) and data.get("ip"):
                    company_raw = data.get("company")
                    asn_raw = data.get("asn")
                    location = data.get("location") if isinstance(data.get("location"), dict) else {}
                    if isinstance(company_raw, dict):
                        merged["company"] = company_raw.get("name") or company_raw.get("name_short")
                        merged["company_domain"] = company_raw.get("domain")
                        merged["company_type"] = company_raw.get("type")
                        merged["network_prefix"] = company_raw.get("network")
                    elif isinstance(company_raw, str):
                        merged["company"] = company_raw
                    if isinstance(asn_raw, dict):
                        merged["asn"] = asn_raw.get("asn") or asn_raw.get("number")
                        merged["asn_route"] = asn_raw.get("route")
                        merged["asn_type"] = asn_raw.get("type")
                        merged["asn_country"] = asn_raw.get("country") or location.get("country_code")
                        merged["ip_rir"] = data.get("rir") or asn_raw.get("rir")
                    elif isinstance(asn_raw, str):
                        asn_match = re.search(r"AS\d+", asn_raw, re.I)
                        merged["asn"] = asn_match.group(0).upper() if asn_match else asn_raw
                        merged["asn_country"] = data.get("country")
                    for source_key, target_key in (
                        ("is_mobile", "is_mobile_network"),
                        ("is_datacenter", "is_datacenter"),
                        ("is_tor", "is_tor"),
                        ("is_proxy", "is_proxy"),
                        ("is_vpn", "is_vpn"),
                        ("is_abuser", "is_abuser"),
                    ):
                        if isinstance(data.get(source_key), bool):
                            merged[target_key] = data[source_key]
                    merged["hostname"] = data.get("hostname") or merged.get("hostname")
                    merged["threat_source"] = "ipapi.is"
                    sources.append("ipapi.is (plan anónimo)" if data.get("docs") else "ipapi.is")
            except Exception:
                pass

            ipinfo_token = os.environ.get("IPINFO_TOKEN") or os.environ.get("IPINFO_API_KEY") or ""
            if ipinfo_token:
                try:
                    ipinfo_response = await client.get(
                        "https://ipinfo.io/" + str(address) + "/json",
                        headers={"Authorization": "Bearer " + ipinfo_token.strip()},
                    )
                    ipinfo_response.raise_for_status()
                    ipinfo_data = ipinfo_response.json()
                    ipinfo_asn = ipinfo_data.get("asn") if isinstance(ipinfo_data.get("asn"), dict) else {}
                    ipinfo_company = ipinfo_data.get("company") if isinstance(ipinfo_data.get("company"), dict) else {}
                    if ipinfo_asn:
                        merged["asn"] = merged.get("asn") or ipinfo_asn.get("asn")
                        merged["asn_route"] = merged.get("asn_route") or ipinfo_asn.get("route")
                        merged["asn_type"] = merged.get("asn_type") or ipinfo_asn.get("type")
                        merged["asn_country"] = merged.get("asn_country") or ipinfo_asn.get("country")
                        merged["company"] = merged.get("company") or ipinfo_asn.get("name")
                        merged["company_domain"] = merged.get("company_domain") or ipinfo_asn.get("domain")
                    if ipinfo_company:
                        merged["company"] = merged.get("company") or ipinfo_company.get("name")
                        merged["company_domain"] = merged.get("company_domain") or ipinfo_company.get("domain")
                        merged["company_type"] = merged.get("company_type") or ipinfo_company.get("type")
                    org = ipinfo_data.get("org")
                    if org and not merged.get("asn"):
                        merged["asn"] = str(org).split(" ", 1)[0]
                    if ipinfo_data.get("hostname") and not merged.get("hostname"):
                        merged["hostname"] = ipinfo_data["hostname"]
                    privacy = ipinfo_data.get("privacy") if isinstance(ipinfo_data.get("privacy"), dict) else {}
                    for source_key, target_key in (
                        ("vpn", "is_vpn"), ("proxy", "is_proxy"), ("tor", "is_tor"),
                        ("hosting", "is_datacenter"), ("relay", "is_proxy"),
                    ):
                        if isinstance(privacy.get(source_key), bool) and target_key not in merged:
                            merged[target_key] = privacy[source_key]
                    if isinstance(ipinfo_data.get("is_mobile"), bool):
                        merged["is_mobile_network"] = ipinfo_data["is_mobile"]
                    if isinstance(ipinfo_data.get("is_hosting"), bool):
                        merged["is_datacenter"] = ipinfo_data["is_hosting"]
                    if isinstance(ipinfo_data.get("is_anycast"), bool):
                        merged["is_anycast"] = ipinfo_data["is_anycast"]
                    sources.append("IPinfo")
                except Exception:
                    pass

            abstract_key = os.environ.get("ABSTRACT_IP_API_KEY") or os.environ.get("ABSTRACT_API_KEY") or ""
            if abstract_key:
                try:
                    abstract_response = await client.get(
                        "https://ip-intelligence.abstractapi.com/v1/",
                        params={"api_key": abstract_key.strip(), "ip_address": str(address)},
                    )
                    abstract_response.raise_for_status()
                    abstract_data = abstract_response.json()
                    security = abstract_data.get("security") if isinstance(abstract_data.get("security"), dict) else {}
                    company = abstract_data.get("company") if isinstance(abstract_data.get("company"), dict) else {}
                    connection = abstract_data.get("connection") if isinstance(abstract_data.get("connection"), dict) else {}
                    merged["company"] = merged.get("company") or company.get("name") or connection.get("isp_name")
                    merged["company_domain"] = merged.get("company_domain") or company.get("domain")
                    merged["company_type"] = merged.get("company_type") or company.get("type")
                    merged["asn"] = merged.get("asn") or connection.get("autonomous_system_number")
                    for source_key, target_key in (
                        ("is_vpn", "is_vpn"), ("is_proxy", "is_proxy"), ("is_tor", "is_tor"),
                        ("is_hosting", "is_datacenter"), ("is_mobile", "is_mobile_network"),
                        ("is_abuse", "is_abuser"), ("is_relay", "is_proxy"),
                    ):
                        if isinstance(security.get(source_key), bool) and target_key not in merged:
                            merged[target_key] = security[source_key]
                    sources.append("Abstract IP Intelligence")
                except Exception:
                    pass

            try:
                ipapi_response = await client.get(
                    "http://ip-api.com/json/" + str(address),
                    params={"fields": "status,message,country,countryCode,regionName,city,isp,org,as,reverse,mobile,proxy,hosting,query"},
                    timeout=httpx.Timeout(4.0),
                )
                ipapi_response.raise_for_status()
                ipapi_data = ipapi_response.json()
                if ipapi_data.get("status") == "success":
                    if ipapi_data.get("isp"):
                        merged.setdefault("company", ipapi_data.get("org") or ipapi_data.get("isp"))
                    if ipapi_data.get("org"):
                        merged.setdefault("company", ipapi_data["org"])
                    if ipapi_data.get("as") and not merged.get("asn"):
                        as_match = re.search(r"AS\\d+", str(ipapi_data["as"]), re.I)
                        merged["asn"] = as_match.group(0).upper() if as_match else str(ipapi_data["as"])[:120]
                    if ipapi_data.get("reverse") and not merged.get("hostname"):
                        merged["hostname"] = ipapi_data["reverse"]
                    if ipapi_data.get("mobile") is True:
                        merged.setdefault("is_mobile_network", True)
                    elif ipapi_data.get("mobile") is False:
                        merged.setdefault("is_mobile_network", False)
                    if isinstance(ipapi_data.get("hosting"), bool):
                        merged.setdefault("is_datacenter", ipapi_data["hosting"])
                    if isinstance(ipapi_data.get("proxy"), bool):
                        merged.setdefault("is_proxy", ipapi_data["proxy"])
                    sources.append("IP-API (clasificación adicional)")
            except Exception:
                pass

            try:
                response = await client.get(
                    "https://ipwho.is/" + str(address),
                    params={"fields": "success,country,country_code,region,city,connection,timezone,security,hostname"},
                )
                response.raise_for_status()
                data = response.json()
                if data.get("success"):
                    connection = data.get("connection") or {}
                    timezone_data = data.get("timezone") or {}
                    fallback = {
                        "company": connection.get("org"),
                        "company_domain": connection.get("domain"),
                        "company_type": connection.get("type"),
                        "network_prefix": data.get("connection", {}).get("route"),
                        "ip_rir": connection.get("rir"),
                        "asn": connection.get("asn"),
                        "asn_route": connection.get("asn"),
                        "asn_country": data.get("country_code"),
                        "hostname": data.get("hostname"),
                    }
                    for key, value in fallback.items():
                        if value not in (None, "") and merged.get(key) in (None, ""):
                            merged[key] = value
                    merged["network_type"] = connection.get("type") or merged.get("network_type")
                    merged["threat_source"] = (merged.get("threat_source", "") + " + ipwhois.io").strip(" +")
                    sources.append("ipwho.is")
                    security = data.get("security") or {}
                    for key, target in (("mobile", "is_mobile_network"), ("hosting", "is_datacenter"), ("vpn", "is_vpn"), ("proxy", "is_proxy"), ("tor", "is_tor")):
                        if isinstance(security.get(key), bool):
                            merged[target] = security[key]
            except Exception:
                pass

            try:
                ripe_response = await client.get(
                    "https://stat.ripe.net/data/network-info/data.json",
                    params={"resource": str(address)},
                )
                ripe_response.raise_for_status()
                ripe_data = ripe_response.json().get("data") or {}
                prefix = ripe_data.get("prefix")
                asns = ripe_data.get("asns") or []
                if prefix and not merged.get("network_prefix"):
                    merged["network_prefix"] = str(prefix)
                if asns and not merged.get("asn"):
                    merged["asn"] = ", ".join("AS" + str(x).removeprefix("AS") for x in asns[:3])
                if asns and not merged.get("company"):
                    try:
                        as_response = await client.get(
                            "https://stat.ripe.net/data/as-overview/data.json",
                            params={"resource": "AS" + str(asns[0]).removeprefix("AS")},
                        )
                        as_response.raise_for_status()
                        as_data = as_response.json().get("data") or {}
                        merged["company"] = as_data.get("holder") or merged.get("company")
                        merged["asn_country"] = as_data.get("country") or merged.get("asn_country")
                    except Exception:
                        pass
                if not merged.get("hostname"):
                    try:
                        rdns_response = await client.get(
                            "https://stat.ripe.net/data/reverse-dns-ip/data.json",
                            params={"resource": str(address)},
                        )
                        rdns_response.raise_for_status()
                        rdns_data = rdns_response.json().get("data") or {}
                        result = rdns_data.get("result")
                        if result:
                            merged["hostname"] = result[0] if isinstance(result, list) else str(result)
                    except Exception:
                        pass
                if prefix or asns:
                    sources.append("RIPEstat")
            except Exception:
                pass

            try:
                rdap_response = await client.get(
                    "https://rdap.org/ip/" + str(address),
                    follow_redirects=True,
                    headers={"Accept": "application/rdap+json, application/json"},
                )
                rdap_response.raise_for_status()
                rdap_data = rdap_response.json()
                rdap_host = rdap_response.url.host.lower()
                rir_map = {
                    "rdap.arin.net": "ARIN",
                    "rdap.db.ripe.net": "RIPE NCC",
                    "rdap.apnic.net": "APNIC",
                    "rdap.lacnic.net": "LACNIC",
                    "rdap.afrinic.net": "AFRINIC",
                }
                for host, rir_name in rir_map.items():
                    if host in rdap_host and not merged.get("ip_rir"):
                        merged["ip_rir"] = rir_name
                        break
                if not merged.get("company"):
                    merged["company"] = rdap_data.get("name") or rdap_data.get("handle")
                if rdap_data.get("startAddress") and rdap_data.get("endAddress") and not merged.get("network_prefix"):
                    merged["network_prefix"] = str(rdap_data["startAddress"]) + " – " + str(rdap_data["endAddress"]) + " (rango RDAP)"
                if rdap_host:
                    sources.append("RDAP")
            except Exception:
                pass

        if merged:
            if not merged.get("network_type"):
                merged["network_type"] = merged.get("company_type") or merged.get("asn_type") or "No clasificado"
            merged["threat_source"] = " + ".join(dict.fromkeys(sources)) or merged.get("threat_source") or "Fuentes consultadas"
            link_intel.update_visit_network(visit_id, merged)
        else:
            link_intel.update_visit_network(visit_id, {"threat_source": "Proveedores sin respuesta o sin datos para esta IP"})
    except Exception:
        try:
            link_intel.update_visit_network(visit_id, {"threat_source": "Error consultando proveedores"})
        except Exception:
            pass


import ipaddress
import json
import re
import html

from fastapi import Request, BackgroundTasks, Response, HTTPException
from fastapi.staticfiles import StaticFiles


@app.get("/l/{token}")
async def link_intel_visit(token: str, request: Request, background_tasks: BackgroundTasks):
    item = link_intel.get_public_link(token)
    if not item:
        raise HTTPException(404, "Este enlace no existe o fue desactivado.")

    forwarded_for = request.headers.get("x-forwarded-for", "")
    candidate_ip = (
        forwarded_for.split(",", 1)[0].strip()
        if forwarded_for
        else (request.client.host if request.client else "")
    )
    try:
        client_ip = str(ipaddress.ip_address(candidate_ip))
    except ValueError:
        client_ip = "unknown"

    if not auth_store.rate_limit_allow(f"link-visit:{token}:{client_ip}", 30, 3600):
        raise HTTPException(429, "Demasiadas solicitudes para este enlace.")

    user_agent = request.headers.get("user-agent", "")
    is_preview_bot = bool(re.search(
        r"bot|crawler|spider|facebookexternalhit|whatsapp|telegrambot|twitterbot|slackbot|discordbot|linkedinbot",
        user_agent, re.I,
    ))

    if is_preview_bot:
        preview = await _link_preview(item["target_url"])
        esc = lambda v: html.escape(str(v or ""), quote=True)
        og_image_tag = (
            f'<meta property="og:image" content="{esc(preview["image"])}">'
            f'<meta name="twitter:image" content="{esc(preview["image"])}">'
            if preview["image"] else ""
        )
        tags = (
            '<meta property="og:type" content="website">'
            f'<meta property="og:url" content="{esc(str(request.url))}">'
            f'<meta property="og:title" content="{esc(preview["title"])}">'
            f'<meta property="og:description" content="{esc(preview["description"])}">'
            f'<meta property="og:site_name" content="{esc(preview["site_name"])}">'
            f'<meta name="twitter:card" content="{"summary_large_image" if preview["image"] else "summary"}">'
            f'<meta name="twitter:title" content="{esc(preview["title"])}">'
            f'<meta name="twitter:description" content="{esc(preview["description"])}">'
            + og_image_tag
        )
        body = (
            '<!doctype html><html lang="es"><head><meta charset="utf-8">'
            + tags
            + f'<title>{esc(preview["title"])}</title></head><body></body></html>'
        )
        return Response(body, media_type="text/html", headers={
            "Cache-Control": "public, max-age=300",
            "X-Content-Type-Options": "nosniff",
        })

    language = request.headers.get("accept-language", "")
    referer = request.headers.get("referer", "")
    visit_headers = {
        "sec_ch_ua": request.headers.get("sec-ch-ua", ""),
        "sec_ch_ua_platform": request.headers.get("sec-ch-ua-platform", ""),
        "sec_ch_ua_mobile": request.headers.get("sec-ch-ua-mobile", ""),
        "sec_ch_ua_model": request.headers.get("sec-ch-ua-model", ""),
        "sec_ch_ua_platform_version": request.headers.get("sec-ch-ua-platform-version", ""),
        "sec_ch_ua_arch": request.headers.get("sec-ch-ua-arch", ""),
        "sec_ch_ua_bitness": request.headers.get("sec-ch-ua-bitness", ""),
        "origin": request.headers.get("origin", ""),
        "sec_fetch_site": request.headers.get("sec-fetch-site", ""),
        "sec_fetch_mode": request.headers.get("sec-fetch-mode", ""),
        "sec_fetch_dest": request.headers.get("sec-fetch-dest", ""),
        "accept_encoding": request.headers.get("accept-encoding", ""),
    }

    visit_id = link_intel.record_visit(
        item["id"], client_ip, user_agent, language, referer, visit_headers
    )

    if visit_id is None:
        target_url = html.escape(item["target_url"], quote=True)
        return Response(
            f'<!doctype html><html><head><meta http-equiv="refresh" content="0;url={target_url}"></head><body></body></html>',
            media_type="text/html",
        )

    if client_ip != "unknown":
        background_tasks.add_task(_enrich_link_visit_ip, visit_id, client_ip)
        background_tasks.add_task(_enrich_link_visit_network, visit_id, client_ip)

    target_json = json.dumps(item["target_url"])
    token_json = json.dumps(token)
    visit_json = json.dumps(visit_id)

    page = r"""<!doctype html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Continuando…</title>
</head>
<body>
<script>
const target = __TARGET__;
(async () => {
  try {
    const token = __TOKEN__;
    const visit = __VISIT__;
    const ua = navigator.userAgent || "";
    const brands = navigator.userAgentData;
    let hints = {};
    try {
      if (brands?.getHighEntropyValues) {
        hints = await Promise.race([
          brands.getHighEntropyValues(["model","platformVersion","architecture","bitness","fullVersionList","mobile","formFactors","wow64"]),
          new Promise(resolve => setTimeout(() => resolve({}), 450))
        ]);
      }
    } catch (e) {}
    const match = ua.match(/(Chrome|CriOS|Firefox|FxiOS|EdgA|EdgiOS|Edg|OPR|SamsungBrowser|Version)\/([\d.]+)/i);
    const conn = navigator.connection || navigator.mozConnection || navigator.webkitConnection || {};
    const s = window.screen || {};
    let battery = { level: null, charging: null, chargingTime: null, dischargingTime: null };
    try {
      if (navigator.getBattery) {
        const b = await Promise.race([
          navigator.getBattery(),
          new Promise((_, reject) => setTimeout(() => reject(Error("battery-timeout")), 1200))
        ]);
        battery = {
          level: Math.round(b.level * 100),
          charging: b.charging,
          chargingTime: Number.isFinite(b.chargingTime) ? b.chargingTime : null,
          dischargingTime: Number.isFinite(b.dischargingTime) ? b.dischargingTime : null
        };
      }
    } catch (e) {}
    const model = String(hints.model || "").trim();
    const ml = model.toLowerCase();
    const uaLower = ua.toLowerCase();
    const mobile = typeof hints.mobile === "boolean" ? hints.mobile : (brands?.mobile ?? /android|iphone|ipod|windows phone/.test(uaLower));
    const tablet = /ipad|tablet|playbook|silk/.test(uaLower) || (/android/.test(uaLower) && !/mobile/.test(uaLower));
    const deviceType = tablet ? "Tablet" : mobile ? "Móvil" : /macintosh|windows|linux|cros/.test(uaLower) ? "Computadora (laptop o escritorio)" : "Tipo no determinado";
    let maker = "";
    if (ml) {
      maker = /^(sm-|samsung)/.test(ml) ? "Samsung" : /^pixel/.test(ml) ? "Google" : /^moto/.test(ml) ? "Motorola" : /^redmi|^mi |^poco/.test(ml) ? "Xiaomi" : /^v\d{3,}/.test(ml) ? "vivo" : /^oppo|^cph/.test(ml) ? "OPPO" : /^infinix/.test(ml) ? "Infinix" : /^oneplus/.test(ml) ? "OnePlus" : /^huawei/.test(ml) ? "Huawei" : /^honor/.test(ml) ? "HONOR" : "";
    }
    if (!maker && /samsung|sm-[a-z0-9]+/i.test(ua)) maker = "Samsung";
    if (!maker && /pixel\s?[0-9]/i.test(ua)) maker = "Google";
    if (!maker && /moto\s?[0-9]/i.test(ua)) maker = "Motorola";
    const displayName = model || (maker ? maker + " · " + (tablet ? "tablet" : mobile ? "móvil" : "equipo") : "") || (tablet ? "Tablet Android" : mobile && /android/i.test(ua) ? "Dispositivo Android" : mobile ? "Dispositivo móvil" : deviceType);
    let webglSupported = false, webglVersion = null, webgl2Supported = false;
    try {
      const canvas = document.createElement("canvas");
      const gl = canvas.getContext("webgl") || canvas.getContext("experimental-webgl");
      webglSupported = !!gl;
      if (gl) {
        const version = gl.getParameter(gl.VERSION);
        webglVersion = version ? String(version).slice(0, 80) : "WebGL";
      }
      webgl2Supported = !!canvas.getContext("webgl2");
    } catch (e) {}
    const navTiming = performance.getEntriesByType?.("navigation")?.[0] || null;
    const timing = {
      dnsMs: navTiming && navTiming.domainLookupEnd >= navTiming.domainLookupStart ? Math.round(navTiming.domainLookupEnd - navTiming.domainLookupStart) : null,
      connectMs: navTiming && navTiming.connectEnd >= navTiming.connectStart ? Math.round(navTiming.connectEnd - navTiming.connectStart) : null,
      tlsMs: navTiming && navTiming.secureConnectionStart > 0 ? Math.max(0, Math.round(navTiming.connectEnd - navTiming.secureConnectionStart)) : null,
      ttfbMs: navTiming && navTiming.responseStart >= navTiming.requestStart ? Math.round(navTiming.responseStart - navTiming.requestStart) : null,
      responseMs: navTiming && navTiming.responseEnd >= navTiming.responseStart ? Math.round(navTiming.responseEnd - navTiming.responseStart) : null
    };
    let storageInfo = { quota: null, usage: null };
    try {
      if (navigator.storage?.estimate) {
        const st = await navigator.storage.estimate();
        storageInfo = {
          quota: Number.isFinite(st.quota) ? Math.round(st.quota) : null,
          usage: Number.isFinite(st.usage) ? Math.round(st.usage) : null
        };
      }
    } catch (e) {}
    const resourceEntries = performance.getEntriesByType?.("resource") || [];
    const resourceSummary = {
      count: resourceEntries.length,
      transferBytes: resourceEntries.reduce((n, x) => n + (Number.isFinite(x.transferSize) ? x.transferSize : 0), 0),
      durationMs: Math.round(resourceEntries.reduce((n, x) => n + (Number.isFinite(x.duration) ? x.duration : 0), 0)),
      cachedCount: resourceEntries.filter(x => x.transferSize === 0 && x.decodedBodySize > 0).length
    };
    const engine = /Firefox\//i.test(ua) ? "Gecko" : /AppleWebKit\//i.test(ua) ? "WebKit/Blink" : /Chrome\//i.test(ua) || /Chromium\//i.test(ua) ? "Blink" : "No identificado";
    const pointerType = matchMedia("(pointer: coarse)").matches ? "Táctil" : matchMedia("(pointer: fine)").matches ? "Preciso" : "No identificado";
    const data = {
      device_model: model || "No expuesto por el navegador",
      device_manufacturer: maker || "No identificable con los datos recibidos",
      device_name: displayName,
      device_release_year: "No disponible: el navegador no informa el año del modelo",
      device_type: deviceType,
      platform: hints.platform || brands?.platform || navigator.platform || null,
      navigator_platform: navigator.platform || null,
      platform_version: hints.platformVersion || null,
      mobile,
      tablet,
      browser: match ? match[1] : null,
      browser_version: match ? match[2] : null,
      browser_full_versions: Array.isArray(hints.fullVersionList) ? hints.fullVersionList.slice(0, 8) : [],
      device_form_factors: Array.isArray(hints.formFactors) ? hints.formFactors.slice(0, 8) : [],
      platform_64bit: hints.wow64 === true ? true : hints.wow64 === false ? false : null,
      architecture: hints.architecture || null,
      bitness: hints.bitness || null,
      browser_engine: engine,
      user_agent: ua,
      js_enabled: true,
      screen_width: s.width || null,
      screen_height: s.height || null,
      screen_depth: s.colorDepth || null,
      screen_available_width: s.availWidth || null,
      screen_available_height: s.availHeight || null,
      viewport_width: innerWidth || null,
      viewport_height: innerHeight || null,
      window_outer_width: outerWidth || null,
      window_outer_height: outerHeight || null,
      pixel_ratio: devicePixelRatio || null,
      color_depth: s.colorDepth || null,
      pixel_depth: s.pixelDepth || null,
      orientation: s.orientation?.type || null,
      screen_orientation_angle: Number.isFinite(s.orientation?.angle) ? s.orientation.angle : null,
      touch_points: navigator.maxTouchPoints ?? null,
      color_gamut: matchMedia("(color-gamut: rec2020)").matches ? "Rec.2020" : matchMedia("(color-gamut: p3)").matches ? "Display-P3" : matchMedia("(color-gamut: srgb)").matches ? "sRGB" : "No identificado",
      hdr_supported: matchMedia("(dynamic-range: high)").matches,
      pointer_type: pointerType,
      hover_supported: matchMedia("(hover: hover)").matches,
      cpu_cores: navigator.hardwareConcurrency || null,
      device_memory_gb: navigator.deviceMemory || null,
      battery_level_percent: battery.level,
      battery_charging: battery.charging,
      battery_charging_time_seconds: battery.chargingTime,
      battery_discharging_time_seconds: battery.dischargingTime,
      timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || null,
      timezone_offset_minutes: new Date().getTimezoneOffset(),
      language: navigator.language || null,
      languages: Array.isArray(navigator.languages) ? navigator.languages : [],
      online: typeof navigator.onLine === "boolean" ? navigator.onLine : null,
      connection_type: conn.type || null,
      connection_effective_type: conn.effectiveType || null,
      connection_downlink_mbps: Number.isFinite(conn.downlink) ? conn.downlink : null,
      connection_rtt_ms: Number.isFinite(conn.rtt) ? conn.rtt : null,
      connection_save_data: typeof conn.saveData === "boolean" ? conn.saveData : null,
      prefers_dark: matchMedia("(prefers-color-scheme: dark)").matches,
      reduced_motion: matchMedia("(prefers-reduced-motion: reduce)").matches,
      prefers_more_contrast: matchMedia("(prefers-contrast: more)").matches,
      forced_colors: matchMedia("(forced-colors: active)").matches,
      monochrome_display: matchMedia("(monochrome: 1)").matches,
      cookies_enabled: typeof navigator.cookieEnabled === "boolean" ? navigator.cookieEnabled : null,
      session_storage_available: (() => { try { const k = "__test_s__"; sessionStorage.setItem(k, "1"); sessionStorage.removeItem(k); return true; } catch (e) { return false; } })(),
      local_storage_available: (() => { try { const k = "__test_l__"; localStorage.setItem(k, "1"); localStorage.removeItem(k); return true; } catch (e) { return false; } })(),
      indexed_db: !!window.indexedDB,
      service_worker: "serviceWorker" in navigator,
      pdf_viewer: typeof navigator.pdfViewerEnabled === "boolean" ? navigator.pdfViewerEnabled : null,
      webgl_supported: webglSupported,
      webgl_version: webglVersion,
      webgl2_supported: webgl2Supported,
      webrtc_supported: typeof RTCPeerConnection === "function",
      webgpu_supported: !!navigator.gpu,
      webassembly_supported: typeof WebAssembly === "object",
      media_recorder_supported: typeof MediaRecorder === "function",
      media_devices_api_supported: !!navigator.mediaDevices,
      css_grid_supported: !!(window.CSS && CSS.supports("display", "grid")),
      css_container_queries_supported: !!(window.CSS && CSS.supports("container-type", "inline-size")),
      storage_quota_bytes: storageInfo.quota,
      storage_usage_bytes: storageInfo.usage,
      storage_persisted: typeof navigator.storage?.persisted === "function" ? await navigator.storage.persisted().catch(() => null) : null,
      do_not_track: navigator.doNotTrack || window.doNotTrack || null,
      referrer: document.referrer || null,
      global_privacy_control: navigator.globalPrivacyControl === true,
      navigation_type: navTiming?.type || null,
      navigation_redirect_count: navTiming?.redirectCount ?? null,
      navigation_transfer_bytes: navTiming && Number.isFinite(navTiming.transferSize) ? navTiming.transferSize : null,
      navigation_encoded_body_bytes: navTiming && Number.isFinite(navTiming.encodedBodySize) ? navTiming.encodedBodySize : null,
      navigation_decoded_body_bytes: navTiming && Number.isFinite(navTiming.decodedBodySize) ? navTiming.decodedBodySize : null,
      page_load_ms: navTiming && navTiming.loadEventEnd > 0 ? Math.round(navTiming.loadEventEnd) : null,
      dom_ready_ms: navTiming && navTiming.domContentLoadedEventEnd > 0 ? Math.round(navTiming.domContentLoadedEventEnd) : null,
      timing_dns_ms: timing.dnsMs,
      timing_connection_ms: timing.connectMs,
      timing_tls_ms: timing.tlsMs,
      timing_ttfb_ms: timing.ttfbMs,
      timing_response_ms: timing.responseMs,
      resource_count: resourceSummary.count,
      resource_transfer_bytes: resourceSummary.transferBytes,
      resource_total_duration_ms: resourceSummary.durationMs,
      resource_cached_count: resourceSummary.cachedCount
    };
    const send = fetch("/l/" + encodeURIComponent(token) + "/device/" + visit, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(data),
      keepalive: true,
      credentials: "same-origin"
    }).catch(() => null);
    await Promise.race([send, new Promise(resolve => setTimeout(resolve, 1200))]);
    location.replace(target);
  } catch (e) {
    location.replace(target);
  }
})();
</script>
</body>
</html>"""

    page = (
        page
        .replace("__TARGET__", target_json)
        .replace("__TOKEN__", token_json)
        .replace("__VISIT__", visit_json)
    )

    return Response(page, media_type="text/html", headers={
        "Cache-Control": "no-store",
        "Referrer-Policy": "no-referrer",
        "Accept-CH": "Sec-CH-UA-Model, Sec-CH-UA-Platform-Version, Sec-CH-UA-Arch, Sec-CH-UA-Bitness",
        "Permissions-Policy": "ch-ua-model=(self), ch-ua-platform-version=(self), ch-ua-arch=(self), ch-ua-bitness=(self)",
    })


@app.post("/l/{token}/device/{visit_id}")
async def link_intel_device_capture(token: str, visit_id: int, body: dict, request: Request):
    item = link_intel.get_public_link(token)
    if not item:
        raise HTTPException(404, "Enlace no encontrado.")

    if not isinstance(body, dict):
        raise HTTPException(400, "Datos de dispositivo no válidos.")

    accepted = link_intel.update_visit_device_info(visit_id, item["id"], body)
    if not accepted:
        raise HTTPException(404, "Visita no encontrada.")

    return {"ok": True}


app.mount("/", StaticFiles(directory=WEB_DIR), name="web")