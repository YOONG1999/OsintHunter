import phonenumbers
from phonenumbers import carrier, geocoder, timezone
from phonenumbers.phonenumberutil import NumberParseException, PhoneNumberType

from .base import Module, Skip, register

TYPE_NAMES = {
    PhoneNumberType.MOBILE: "Móvil",
    PhoneNumberType.FIXED_LINE: "Fijo",
    PhoneNumberType.FIXED_LINE_OR_MOBILE: "Fijo o móvil",
    PhoneNumberType.TOLL_FREE: "Gratuito",
    PhoneNumberType.PREMIUM_RATE: "Tarificación especial",
    PhoneNumberType.SHARED_COST: "Coste compartido",
    PhoneNumberType.VOIP: "VoIP",
    PhoneNumberType.PERSONAL_NUMBER: "Número personal",
    PhoneNumberType.PAGER: "Buscapersonas",
    PhoneNumberType.UAN: "UAN",
    PhoneNumberType.VOICEMAIL: "Buzón de voz",
}


def parse(ctx) -> phonenumbers.PhoneNumber:
    region = (ctx.settings.get("default_region") or "").upper() or None
    raw = ctx.value
    try:
        return phonenumbers.parse(raw, None if raw.startswith("+") else region)
    except NumberParseException as e:
        raise Skip(
            "No se pudo interpretar el número. Escríbelo con prefijo internacional (+34…, +54…) "
            "o define tu país por defecto en Ajustes."
        ) from e


@register
class PhoneInfo(Module):
    name = "phone_info"
    title = "Análisis del teléfono"
    description = "País, región, operador original, tipo de línea y zona horaria (sin conexión, base de Google libphonenumber)."
    inputs = ("phone",)
    sources = ("libphonenumber",)

    async def run(self, ctx):
        n = parse(ctx)
        e164 = phonenumbers.format_number(n, phonenumbers.PhoneNumberFormat.E164)
        digits = e164.lstrip("+")
        region = phonenumbers.region_code_for_number(n)
        country = geocoder.country_name_for_number(n, "es")
        place = geocoder.description_for_number(n, "es")
        possible = phonenumbers.is_possible_number(n)
        valid = phonenumbers.is_valid_number(n)
        number_type = phonenumbers.number_type(n)
        original_carrier = carrier.name_for_number(n, "es") or None
        national_number = phonenumbers.national_significant_number(n)
        ctx.enrich({
            "Válido": "Sí" if valid else "No (el rango no figura como asignado)",
            "Formato posible": "Sí" if possible else "No",
            "Código de país": f"+{n.country_code}",
            "Código de región": region,
            "Número nacional": national_number,
            "E.164": e164,
            "Internacional": phonenumbers.format_number(n, phonenumbers.PhoneNumberFormat.INTERNATIONAL),
            "Nacional": phonenumbers.format_number(n, phonenumbers.PhoneNumberFormat.NATIONAL),
            "País": f"{country} ({region})" if country else region,
            "Zona / área del prefijo": place if place and place != country else None,
            "Operador de origen (base de numeración)": original_carrier,
            "Tipo de línea": TYPE_NAMES.get(number_type, "Desconocido"),
            "Zona horaria": list(timezone.time_zones_for_number(n)) or None,
            "Fuente del operador": "Metadatos estáticos de libphonenumber; no confirma el operador actual tras una portabilidad.",
            "_links": [
                ["WhatsApp", f"https://wa.me/{digits}"],
                ["Telegram", f"https://t.me/+{digits}"],
                ["Buscar coincidencias públicas", f'https://www.google.com/search?q="{e164}" OR "{digits}"'],
                ["Sync.me", f"https://sync.me/search/?number={digits}"],
            ],
        })
        ctx.message = (
            f"{'Válido' if valid else 'No validado'} · {country or region or 'País desconocido'}"
            f" · {TYPE_NAMES.get(number_type, 'Tipo desconocido')}"
            + (f" · operador de origen: {original_carrier}" if original_carrier else "")
        )
        loc = ", ".join(x for x in (place if place != country else None, country) if x)
        if loc:
            ctx.add("location", loc, rel="ubicación del prefijo", pivot=False)


@register
class Numverify(Module):
    name = "numverify"
    title = "Numverify"
    description = "Validación en línea del número y operador actual."
    inputs = ("phone",)
    keys = ("numverify",)
    sources = ("Numverify",)

    async def run(self, ctx):
        n = parse(ctx)
        e164 = phonenumbers.format_number(n, phonenumbers.PhoneNumberFormat.E164)
        st, d = await ctx.get_json(
            "https://apilayer.net/api/validate",
            params={"access_key": ctx.key("numverify"), "number": e164.lstrip("+")},
        )
        if not isinstance(d, dict):
            ctx.message = f"Numverify no devolvió JSON válido (HTTP {st})"
            return
        error = d.get("error")
        if error:
            info = error.get("info") if isinstance(error, dict) else str(error)
            ctx.message = f"Numverify: {info or f'respuesta HTTP {st}'}"
            return
        ctx.enrich({
            "Numverify: válido": d.get("valid"),
            "Numverify: número internacional": d.get("international_format"),
            "Numverify: número local": d.get("local_format"),
            "Numverify: código de país": d.get("country_code"),
            "Numverify: país": d.get("country_name"),
            "Numverify: ubicación": d.get("location"),
            "Numverify: operador actual informado por proveedor": d.get("carrier"),
            "Numverify: tipo de línea": d.get("line_type"),
            "Numverify: fuente": "Numverify / APILayer",
        })
        ctx.message = (
            f"Numverify: {'válido' if d.get('valid') else 'no válido'}"
            f" · {d.get('country_name') or d.get('country_code') or 'país sin datos'}"
            f" · {d.get('line_type') or 'tipo sin datos'}"
            f" · {d.get('carrier') or 'operador sin datos'}"
        )
