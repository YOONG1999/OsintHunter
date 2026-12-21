import re
from urllib.parse import urlparse

from .base import Module, register, Skip


def clean_cuit(value):
    return re.sub(r"\D", "", value or "")


def validate_cuit(value):
    digits = clean_cuit(value)
    if len(digits) != 11:
        return False
    weights = (5, 4, 3, 2, 7, 6, 5, 4, 3, 2)
    total = sum(int(digits[i]) * weights[i] for i in range(10))
    check = 11 - total % 11
    if check == 11:
        check = 0
    elif check == 10:
        return False
    return check == int(digits[10])


@register
class ArgentinaCuit(Module):
    name = "argentina_cuit"
    title = "Argentina · Validación CUIT/CUIL"
    description = "Comprueba formato y dígito verificador. No consulta titulares ni infiere género o identidad."
    inputs = ("cuit",)
    sources = ("Validación matemática local",)

    async def run(self, ctx):
        digits = clean_cuit(ctx.value)
        if not validate_cuit(digits):
            ctx.enrich({"CUIT/CUIL válido": False, "Motivo": "Formato o dígito verificador no válido."})
            return
        ctx.enrich({
            "CUIT/CUIL válido": True,
            "CUIT/CUIL formateado": f"{digits[:2]}-{digits[2:10]}-{digits[10]}",
            "Alcance": "Validación matemática únicamente; no confirma titularidad ni vigencia registral."
        })


@register
class ArgentinaDomain(Module):
    name = "argentina_domain"
    title = "Argentina · Dominio y NIC.ar"
    description = "Consulta DNS y RDAP cuando existe soporte. No confunde falta de resolución con dominio libre."
    inputs = ("domain",)
    sources = ("DNS", "RDAP", "NIC.ar")

    async def run(self, ctx):
        domain = ctx.value.strip().lower().rstrip(".")
        attrs = {"Dominio consultado": domain}
        if not domain.endswith(".ar"):
            attrs["Dominio argentino"] = False
        else:
            attrs["Dominio argentino"] = True
        st, data = await ctx.get_json(f"https://rdap.org/domain/{domain}")
        if st == 200 and isinstance(data, dict):
            events = {x.get("eventAction"): x.get("eventDate") for x in data.get("events", [])}
            attrs["Estado RDAP"] = data.get("status")
            attrs["Alta RDAP"] = events.get("registration")
            attrs["Vencimiento RDAP"] = events.get("expiration")
            attrs["Registrador"] = next((e.get("vcardArray", [None, []])[1][0][3]
                for e in data.get("entities", []) if "registrar" in e.get("roles", []) and e.get("vcardArray", [None, []])[1]), None)
            attrs["Registro consultado"] = "RDAP"
        elif st == 404:
            attrs["Estado RDAP"] = "Sin registro RDAP encontrado; no equivale a disponibilidad confirmada."
        else:
            attrs["Estado RDAP"] = f"No concluyente (HTTP {st})"
        ctx.enrich(attrs)


@register
class ArgentinaGeoRef(Module):
    name = "argentina_georef"
    title = "Argentina · GeoRef"
    description = "Normaliza una dirección aportada por el usuario mediante la API pública GeoRef del IGN. No identifica residentes."
    inputs = ("location",)
    sources = ("GeoRef · IGN / datos.gob.ar",)
    deep = True

    async def run(self, ctx):
        address = ctx.value.strip()
        if len(address) < 5:
            raise Skip("Ingresá una dirección suficientemente completa.")
        st, data = await ctx.get_json("https://apis.datos.gob.ar/georef/api/direcciones",
            params={"direccion": address, "max": 1, "exacto": "false"})
        rows = data.get("direcciones", []) if st == 200 and isinstance(data, dict) else []
        if not rows:
            ctx.message = "GeoRef no devolvió una coincidencia para esa dirección."
            return
        item = rows[0]
        loc = item.get("ubicacion") or {}
        calle = item.get("calle") or {}
        localidad = item.get("localidad_censal") or item.get("localidad") or {}
        municipio = item.get("municipio") or {}
        provincia = item.get("provincia") or {}
        ctx.enrich({
            "Dirección normalizada": item.get("nomenclatura"),
            "Calle": calle.get("nombre"),
            "Altura": (item.get("altura") or {}).get("valor"),
            "Localidad": localidad.get("nombre"),
            "Municipio": municipio.get("nombre"),
            "Provincia": provincia.get("nombre"),
            "Coordenadas aproximadas de la dirección": {"lat": loc.get("lat"), "lon": loc.get("lon")} if loc else None,
            "Confianza GeoRef": item.get("confianza"),
            "Fuente": "https://georef.datos.gob.ar/"
        })


@register
class ArgentinaDDJJ(Module):
    name = "argentina_ddjj_public"
    title = "Argentina · DDJJ de funcionarios públicos"
    description = "Busca coincidencias en datasets públicos de declaraciones juradas. Los resultados requieren verificación de identidad."
    inputs = ("person",)
    sources = ("Datos abiertos · Ministerio de Justicia / Oficina Anticorrupción",)
    deep = True
    timeout = 60

    async def run(self, ctx):
        name = " ".join(ctx.value.split())
        if len(name.split()) < 2:
            raise Skip("Ingresá nombre y apellido para consultar el dataset público.")
        base = "https://datos.jus.gob.ar/api/3/action"
        st, package = await ctx.get_json(f"{base}/package_show",
            params={"id": "declaraciones-juradas-patrimoniales-integrales-de-funcionarios-publicos"})
        if st != 200 or not isinstance(package, dict) or not package.get("success"):
            ctx.message = "El portal de datos abiertos no respondió con el dataset esperado."
            return
        resources = package.get("result", {}).get("resources", [])
        results = []
        for resource in resources[:3]:
            if not resource.get("datastore_active"):
                continue
            status, data = await ctx.get_json(f"{base}/datastore_search",
                params={"resource_id": resource["id"], "q": name, "limit": 10})
            if status == 200 and isinstance(data, dict) and data.get("success"):
                for row in data.get("result", {}).get("records", []):
                    results.append({
                        "Nombre publicado": row.get("nombre_apellido") or row.get("nombre") or row.get("funcionario"),
                        "Cargo": row.get("cargo") or row.get("funcion"),
                        "Jurisdicción": row.get("jurisdiccion") or row.get("organismo"),
                        "Período": row.get("anio") or row.get("año") or row.get("periodo"),
                        "Tipo de declaración": row.get("tipo_declaracion"),
                        "Recurso": resource.get("url")
                    })
        ctx.enrich({
            "Coincidencias DDJJ públicas": results[:20],
            "Aviso": "Una coincidencia por nombre no confirma identidad. Verificar cargo, jurisdicción y documento oficial.",
            "_links": [["Dataset oficial", "https://datos.jus.gob.ar/dataset/declaraciones-juradas-patrimoniales-integrales-de-funcionarios-publicos"]]
        })
