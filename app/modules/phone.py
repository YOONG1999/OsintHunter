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
        possible_reason = phonenumbers.is_possible_number_with_reason(n)
        possible = possible_reason in (
            phonenumbers.ValidationResult.IS_POSSIBLE,
            phonenumbers.ValidationResult.IS_POSSIBLE_LOCAL_ONLY,
        )
        valid = phonenumbers.is_valid_number(n)
        valid_for_region = phonenumbers.is_valid_number_for_region(n, region) if region else None
        number_type = phonenumbers.number_type(n)
        original_carrier = carrier.name_for_number(n, "es") or None
        national_number = phonenumbers.national_significant_number(n)
        reason_names = {
            phonenumbers.ValidationResult.IS_POSSIBLE: "Longitud posible",
            phonenumbers.ValidationResult.IS_POSSIBLE_LOCAL_ONLY: "Posible solo en formato local",
            phonenumbers.ValidationResult.INVALID_COUNTRY_CODE: "Código de país inválido",
            phonenumbers.ValidationResult.TOO_SHORT: "Demasiado corto",
            phonenumbers.ValidationResult.TOO_LONG: "Demasiado largo",
        }
        national_destination_code = phonenumbers.national_destination_code_length(n)
        area_code_length = phonenumbers.length_of_geographical_area_code(n)
        subscriber_number = national_number[national_destination_code:] if national_destination_code else national_number
        ctx.enrich({
            "Válido según plan de numeración": "Sí" if valid else "No (no coincide con un rango asignado en la base)",
            "Longitud/formato posible": "Sí" if possible else "No",
            "Motivo de validación": reason_names.get(possible_reason, str(possible_reason)),
            "Válido para la región detectada": "Sí" if valid_for_region else ("No" if valid_for_region is False else None),
            "Código de país": f"+{n.country_code}",
            "Código de región": region,
            "Número nacional": national_number,
            "Código de área/destino nacional": national_number[:national_destination_code] if national_destination_code else None,
            "Longitud del código de área geográfico": area_code_length,
            "Número de abonado (segmento)": subscriber_number,
            "Extensión": n.extension or None,
            "E.164": e164,
            "Internacional": phonenumbers.format_number(n, phonenumbers.PhoneNumberFormat.INTERNATIONAL),
            "Nacional": phonenumbers.format_number(n, phonenumbers.PhoneNumberFormat.NATIONAL),
            "RFC3966": phonenumbers.format_number(n, phonenumbers.PhoneNumberFormat.RFC3966),
            "País": f"{country} ({region})" if country else region,
            "Área geográfica aproximada del prefijo (no ubicación actual)": place if place and place != country else (country or None),
            "Operador de origen (base de numeración)": original_carrier,
            "Tipo de línea": TYPE_NAMES.get(number_type, "Desconocido"),
            "Zona horaria": list(timezone.time_zones_for_number(n)) or None,
            "Fuente y alcance": "Google libphonenumber: metadatos del plan de numeración. No identifica al abonado, no confirma que la línea esté activa ni el operador actual tras una portabilidad.",
            "_links": [
                ["Abrir WhatsApp (no verifica que la cuenta exista)", f"https://wa.me/{digits}"],
                ["Telegram", f"https://t.me/+{digits}"],
                ["Buscar coincidencias exactas públicas", f'https://www.google.com/search?q="{e164}" OR "{digits}"'],
                ["Buscar reportes públicos de spam", f'https://www.google.com/search?q="{e164}"+spam+llamadas'],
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
            ctx.add("location", loc, rel="zona del prefijo telefónico (no ubicación actual)", pivot=False)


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
