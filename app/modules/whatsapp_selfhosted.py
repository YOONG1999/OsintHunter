from __future__ import annotations

import re
from html.parser import HTMLParser
from urllib.parse import quote_plus

import phonenumbers
from phonenumbers import carrier, geocoder, timezone

from .base import Module, Skip, register
from .phone import TYPE_NAMES, parse


class _MetaParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.meta: dict[str, str] = {}

    def handle_starttag(self, tag, attrs):
        if tag.lower() != "meta":
            return
        values = {str(k).lower(): str(v) for k, v in attrs if k and v is not None}
        key = (values.get("property") or values.get("name") or "").lower()
        content = values.get("content", "").strip()
        if key and content:
            self.meta[key] = content[:1000]


def _search_links(e164: str, digits: str) -> list[list[str]]:
    queries = (
        ("Coincidencias exactas públicas", f'"{e164}" OR "{digits}"'),
        ("Enlaces públicos wa.me", f'site:wa.me "{digits}"'),
        ("Enlaces públicos api.whatsapp.com", f'site:api.whatsapp.com "{digits}"'),
        ("Referencias públicas de WhatsApp Business", f'"{e164}" ("WhatsApp Business" OR "WhatsApp")'),
        ("Reportes públicos de spam", f'"{e164}" (spam OR estafa OR llamadas)'),
    )
    return [[label, "https://www.google.com/search?q=" + quote_plus(query)] for label, query in queries]


async def _probe_public_click_to_chat(ctx, digits: str) -> dict:
    url = f"https://api.whatsapp.com/send/?phone={digits}&text&type=phone_number&app_absent=0"
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124.0.0.0 Safari/537.36",
        "Accept": "text/html,application/xhtml+xml",
    }
    try:
        response = await ctx.http.get(
            url,
            headers=headers,
            timeout=12,
            follow_redirects=True,
            bypass_cache=True,
            cache_ttl=0,
        )
        parser = _MetaParser()
        if "html" in response.headers.get("content-type", "").lower():
            parser.feed(response.text[:500000])
        title = parser.meta.get("og:title") or parser.meta.get("twitter:title")
        description = parser.meta.get("og:description") or parser.meta.get("description")
        generic = {"whatsapp", "share on whatsapp", "whatsapp web"}
        public_name = title if title and title.strip().casefold() not in generic else None
        return {
            "http_status": response.status_code,
            "final_url": str(response.url),
            "public_display_name_signal": public_name,
            "public_description": description,
            "interpretation": (
                "Se observó un nombre público en metadatos de la página; no prueba por sí solo "
                "que el número esté activo ni que pertenezca a una persona determinada."
                if public_name else
                "La página pública no expuso un nombre verificable. Resultado inconcluso: "
                "no confirma ni descarta que exista una cuenta."
            ),
        }
    except Exception as exc:
        return {
            "status": "unavailable",
            "error_type": type(exc).__name__,
            "detail": str(exc)[:300],
            "interpretation": "No se pudo completar la consulta HTTP pública; no se infiere ningún estado de la cuenta.",
        }


@register
class WhatsAppSelfHosted(Module):
    name = "whatsapp_selfhosted"
    title = "WhatsApp · Self-hosted Zero-Auth"
    description = (
        "Consulta por número introducido manualmente: metadatos telefónicos locales, "
        "señal pública Click to Chat y enlaces de búsqueda. Sin QR, sesión ni vinculación."
    )
    inputs = ("phone",)
    sources = ("libphonenumber", "WhatsApp Click to Chat público", "Consultas web públicas")
    timeout = 25

    async def run(self, ctx):
        number = parse(ctx)
        if not phonenumbers.is_possible_number(number):
            raise Skip("El número no tiene una longitud posible según el plan de numeración.")
        if not phonenumbers.is_valid_number(number):
            raise Skip("El número no coincide con un rango válido del plan de numeración. Revisá el prefijo internacional.")

        e164 = phonenumbers.format_number(number, phonenumbers.PhoneNumberFormat.E164)
        digits = e164.lstrip("+")
        region = phonenumbers.region_code_for_number(number) or "No determinado"
        country = geocoder.country_name_for_number(number, "es") or region
        place = geocoder.description_for_number(number, "es") or "No disponible en la base"
        number_type = phonenumbers.number_type(number)
        line_type = TYPE_NAMES.get(number_type, "Desconocido")
        original_carrier = carrier.name_for_number(number, "es") or "No disponible en metadatos"

        public_probe = await _probe_public_click_to_chat(ctx, digits)
        ctx.enrich({
            "Self-hosted · número consultado": e164,
            "Self-hosted · modo": "Zero-Auth; sin autenticación de WhatsApp, QR ni sesión vinculada",
            "Self-hosted · validación del número": "Válido según metadatos libphonenumber",
            "Self-hosted · país del plan de numeración": country,
            "Self-hosted · región ISO": region,
            "Self-hosted · zona asociada al prefijo": place,
            "Self-hosted · operador original según metadatos": original_carrier,
            "Self-hosted · tipo de línea": line_type,
            "Self-hosted · zonas horarias del número": list(timezone.time_zones_for_number(number)) or [],
            "Self-hosted · señal pública de WhatsApp": public_probe,
            "Self-hosted · enlaces de huella pública": _search_links(e164, digits),
            "Self-hosted · ubicación del dispositivo": "No disponible. Los metadatos del prefijo no son GPS ni ubicación actual.",
            "Self-hosted · datos privados": "No consultados: foto de perfil privada, About, dispositivos vinculados y ajustes de privacidad requieren una sesión autorizada o una API externa que los proporcione.",
            "Self-hosted · límites": "Un resultado HTTP o un nombre público no confirma identidad, titularidad ni actividad actual de la línea. Los resultados de buscadores deben verificarse en su fuente.",
            "_links": [
                ["Abrir Click to Chat", f"https://wa.me/{digits}"],
                ["Abrir WhatsApp Web", f"https://web.whatsapp.com/send?phone={digits}"],
            ],
        })
        ctx.message = (
            f"Zero-Auth completado para {e164}: metadatos telefónicos y señal pública consultados. "
            "No se accedió a datos privados de una cuenta."
        )
