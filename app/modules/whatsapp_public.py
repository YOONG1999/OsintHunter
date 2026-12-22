from urllib.parse import quote_plus

import phonenumbers
from phonenumbers import carrier, geocoder, timezone

from .base import Module, Skip, register
from .phone import TYPE_NAMES, parse


def build_public_search_links(e164: str) -> list[list[str]]:
    digits = e164.lstrip("+")
    exact = f'"{e164}" OR "{digits}"'
    queries = (
        ("Menciones públicas exactas", exact),
        ("Enlaces públicos wa.me", f'site:wa.me "{digits}"'),
        ("Enlaces públicos api.whatsapp.com", f'site:api.whatsapp.com "{digits}"'),
        ("Referencias públicas de WhatsApp Business", f'"{e164}" ("WhatsApp Business" OR "WhatsApp")'),
        ("Reportes públicos de spam", f'"{e164}" (spam OR estafa OR llamadas)'),
    )
    return [
        [label, "https://www.google.com/search?q=" + quote_plus(query)]
        for label, query in queries
    ]


@register
class WhatsAppPublicIntel(Module):
    name = "whatsapp_public_intel"
    title = "WhatsApp · Inteligencia de superficie pública"
    description = (
        "Genera consultas reproducibles sobre menciones públicas y enlaces oficiales de contacto. "
        "No consulta cuentas privadas ni confirma el registro de un número."
    )
    inputs = ("phone",)
    sources = ("libphonenumber", "Consultas web públicas generadas")

    async def run(self, ctx):
        number = parse(ctx)
        if not phonenumbers.is_possible_number(number):
            raise Skip("El número no tiene una longitud posible según el plan de numeración.")

        e164 = phonenumbers.format_number(number, phonenumbers.PhoneNumberFormat.E164)
        digits = e164.lstrip("+")
        country = phonenumbers.region_code_for_number(number) or "No determinado"
        country_name = geocoder.country_name_for_number(number, "es") or country
        number_type = phonenumbers.number_type(number)
        type_name = TYPE_NAMES.get(number_type, "Desconocido")

        ctx.enrich({
            "Número normalizado E.164": e164,
            "País del plan de numeración": country_name,
            "Región ISO": country,
            "Tipo de línea según numeración": type_name,
            "Zona geográfica del prefijo": geocoder.description_for_number(number, "es") or "No disponible en la base de numeración",
            "Operador original según metadatos": carrier.name_for_number(number, "es") or "No disponible",
            "Zona horaria según numeración": list(timezone.time_zones_for_number(number)) or [],
            "Precisión geográfica": "Área asociada al plan de numeración; no representa la ubicación actual del dispositivo.",
            "Enlace oficial Click to Chat": f"https://wa.me/{digits}",
            "Consultas de huella pública": build_public_search_links(e164),
            "Registro de WhatsApp": "No consultado; no se infiere a partir del formato ni de un enlace wa.me.",
            "Foto, estado, dispositivos y privacidad": (
                "No consultados. Estos datos no se consideran información pública verificable "
                "mediante una consulta anónima."
            ),
            "Geolocalización del dispositivo": (
                "No disponible. La región del prefijo no representa la ubicación actual del teléfono."
            ),
            "Alcance y fiabilidad": (
                "Los enlaces permiten revisar manualmente páginas públicas. Una búsqueda sin resultados "
                "no demuestra que no existan menciones; los resultados deben verificarse en su fuente."
            ),
            "_links": [
                ["Abrir chat en WhatsApp", f"https://wa.me/{digits}"],
                ["Abrir WhatsApp Web", f"https://web.whatsapp.com/send?phone={digits}"],
            ],
        })
        ctx.message = (
            f"Consultas públicas preparadas para {e164}. "
            "La existencia de una cuenta de WhatsApp no fue confirmada."
        )
