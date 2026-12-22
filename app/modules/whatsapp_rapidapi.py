import asyncio
import json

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


def _safe_payload(value, key="", depth=0):
    if depth > 6:
        return "[contenido omitido: profundidad]"
    if isinstance(value, dict):
        clean = {}
        for raw_key, raw_value in list(value.items())[:100]:
            name = str(raw_key)[:100]
            if any(term in name.lower() for term in ("base64", "image_data", "photo_data", "picture_data")):
                raw_text = raw_value if isinstance(raw_value, str) else ""
                clean[name] = {
                    "omitted": True,
                    "reason": "contenido binario omitido del informe",
                    "characters": len(raw_text),
                }
            else:
                clean[name] = _safe_payload(raw_value, name, depth + 1)
        return clean
    if isinstance(value, list):
        return [_safe_payload(item, key, depth + 1) for item in value[:100]]
    if isinstance(value, str):
        if len(value) > 4000:
            return value[:4000] + "…[truncado]"
        return value
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return str(value)[:1000]


async def _request_endpoint(ctx, label, path, method, digits, headers):
    url = f"https://{API_HOST}{path}"
    try:
        if method == "GET":
            response = await ctx.http.get(
                url, headers=headers, params={"phone": digits},
                timeout=15, bypass_cache=True, cache_ttl=0,
            )
        else:
            response = await ctx.http.post(
                url,
                headers={**headers, "Content-Type": "application/json"},
                json={"phone": digits},
                timeout=15,
            )
        try:
            payload = response.json()
        except (ValueError, json.JSONDecodeError):
            payload = {"response_text": response.text[:3000]} if response.text else None

        if not 200 <= response.status_code < 300:
            return label, None, {
                "http_status": response.status_code,
                "detail": _safe_payload(payload),
            }

        if isinstance(payload, dict) and any(k in payload for k in ("error", "errors")):
            return label, None, {
                "http_status": response.status_code,
                "provider_error": _safe_payload(payload),
            }

        return label, {
            "http_status": response.status_code,
            "data": _safe_payload(payload),
            "data_available": payload not in (None, "", [], {}),
        }, None
    except Exception as exc:
        return label, None, {
            "error": type(exc).__name__,
            "detail": str(exc)[:400],
        }


@register
class WhatsAppRapidAPI(Module):
    name = "whatsapp_rapidapi"
    title = "WhatsApp · RapidAPI"
    description = (
        "Consulta los seis endpoints del proveedor RapidAPI para un número introducido manualmente. "
        "Los datos privados dependen de lo que el proveedor pueda entregar."
    )
    inputs = ("phone",)
    keys = ("whatsapp_rapidapi",)
    sources = ("WhatsApp OSINT · RapidAPI",)
    timeout = 45

    async def run(self, ctx):
        number = parse(ctx)
        if not phonenumbers.is_valid_number(number):
            raise Skip("El número no coincide con un rango válido del plan de numeración.")
        e164 = phonenumbers.format_number(number, phonenumbers.PhoneNumberFormat.E164)
        digits = e164.lstrip("+")
        api_key = ctx.require_key("whatsapp_rapidapi")
        headers = {
            "x-rapidapi-key": api_key,
            "x-rapidapi-host": API_HOST,
            "Accept": "application/json",
        }

        responses = await asyncio.gather(*(
            _request_endpoint(ctx, label, path, method, digits, headers)
            for label, path, method in ENDPOINTS
        ))
        results = {label: data for label, data, error in responses if data is not None}
        errors = {label: error for label, data, error in responses if error is not None}
        responded = len(results)

        if results:
            ctx.enrich({
                "WhatsApp RapidAPI · número consultado": e164,
                "WhatsApp RapidAPI · respuestas": results,
                "WhatsApp RapidAPI · errores por endpoint": errors or None,
                "WhatsApp RapidAPI · alcance": (
                    "Las respuestas proceden de un proveedor externo. HTTP 200 solo indica que "
                    "el endpoint respondió; data_available=false significa que no entregó datos. "
                    "No se infiere identidad, ubicación GPS ni titularidad."
                ),
            })

        ctx.message = (
            f"RapidAPI: {responded}/{len(ENDPOINTS)} endpoints respondieron con HTTP 2xx; "
            f"{len(errors)} errores. Revisá cada respuesta y su disponibilidad de datos."
        )
        if not results:
            raise Skip(
                "RapidAPI no devolvió respuestas válidas. "
                + json.dumps(errors, ensure_ascii=False)[:700]
            )
