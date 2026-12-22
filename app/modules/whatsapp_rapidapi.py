import base64
import json
import re

import phonenumbers

from .base import Module, Skip, register
from .phone import parse


API_HOST = "whatsapp-osint.p.rapidapi.com"
ENDPOINTS = (
    ("foto_perfil", "/wspic/b64", "GET"),
    ("estado_about", "/about", "GET"),
    ("verificacion_business", "/bizos", "POST"),
    ("dispositivos_vinculados", "/devices", "GET"),
    ("consulta_completa", "/wspic/dck", "GET"),
    ("privacidad", "/privacy", "GET"),
)


def _json_safe(value, depth=0):
    if depth > 5:
        return "[contenido omitido: profundidad]"
    if isinstance(value, dict):
        return {str(k)[:100]: _json_safe(v, depth + 1) for k, v in list(value.items())[:100]}
    if isinstance(value, list):
        return [_json_safe(v, depth + 1) for v in value[:100]]
    if isinstance(value, (str, int, float, bool)) or value is None:
        if isinstance(value, str) and len(value) > 12000:
            return value[:12000] + "…[truncado]"
        return value
    return str(value)[:1000]


@register
class WhatsAppRapidAPI(Module):
    name = "whatsapp_rapidapi"
    title = "WhatsApp · RapidAPI (cuenta propia)"
    description = (
        "Consulta los seis endpoints publicados por WhatsApp OSINT en RapidAPI. "
        "Solo habilitado para el número propio declarado en Ajustes."
    )
    inputs = ("phone",)
    keys = ("whatsapp_rapidapi",)
    sources = ("WhatsApp OSINT · RapidAPI",)
    timeout = 75

    async def run(self, ctx):
        number = parse(ctx)
        if not phonenumbers.is_valid_number(number):
            raise Skip("El número no es válido según libphonenumber.")
        e164 = phonenumbers.format_number(number, phonenumbers.PhoneNumberFormat.E164)
        digits = e164.lstrip("+")
        owner = re.sub(r"\D", "", str(ctx.settings.get("whatsapp_owner_number") or ""))
        if not owner:
            raise Skip("Configurá tu número propio en Ajustes → whatsapp_owner_number antes de usar RapidAPI.")
        if digits != owner:
            raise Skip("RapidAPI está restringido al número propio configurado en OsintHunter.")
        api_key = ctx.require_key("whatsapp_rapidapi")
        headers = {"x-rapidapi-key": api_key, "x-rapidapi-host": API_HOST}
        results = {}
        errors = {}
        for label, path, method in ENDPOINTS:
            url = f"https://{API_HOST}{path}"
            try:
                if method == "GET":
                    response = await ctx.http.get(url, headers=headers, params={"phone": digits}, timeout=18)
                else:
                    response = await ctx.http.post(
                        url, headers={**headers, "Content-Type": "application/json"},
                        json={"phone": digits}, timeout=18
                    )
                try:
                    data = response.json()
                except ValueError:
                    data = {"response_text": response.text[:4000]}
                if response.status_code == 200:
                    if label == "foto_perfil" and isinstance(data, dict):
                        raw = data.get("data") or data.get("image") or data.get("base64")
                        if isinstance(raw, str):
                            try:
                                decoded = base64.b64decode(raw, validate=True)
                                data = {**data, "image_base64": "[imagen recibida; omitida del informe]", "image_bytes": len(decoded)}
                            except Exception:
                                pass
                    results[label] = _json_safe(data)
                else:
                    errors[label] = {"http_status": response.status_code, "detail": _json_safe(data)}
            except Exception as exc:
                errors[label] = {"error": type(exc).__name__, "detail": str(exc)[:500]}
        if results:
            ctx.enrich({
                "WhatsApp RapidAPI · número consultado": e164,
                "WhatsApp RapidAPI · resultados": results,
                "WhatsApp RapidAPI · endpoints con error": errors or None,
                "WhatsApp RapidAPI · alcance": "Proveedor externo. Los campos dependen de la disponibilidad, permisos y respuesta de RapidAPI; no equivalen a una auditoría local de seguridad.",
            })
        ctx.message = f"RapidAPI: {len(results)}/{len(ENDPOINTS)} endpoints respondieron correctamente."
        if not results and errors:
            raise Skip("RapidAPI no devolvió resultados válidos: " + json.dumps(errors, ensure_ascii=False)[:700])
