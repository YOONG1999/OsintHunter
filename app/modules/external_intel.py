"""Integraciones pasivas con Censys y fuentes de transparencia de certificados."""
import base64
import re
from .base import Module, Skip, register


def _domain(value: str) -> str:
    value = (value or "").strip().lower().rstrip(".")
    value = re.sub(r"^https?://", "", value).split("/", 1)[0].split(":", 1)[0]
    if not value or len(value) > 253 or "." not in value:
        raise Skip("Se necesita un dominio válido.")
    if not re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", value):
        raise Skip("El dominio no tiene un formato válido.")
    return value


@register
class CertificateHarvest(Module):
    name = "certificate_harvest"
    title = "Recolección pasiva de subdominios"
    description = "Consulta registros públicos de Certificate Transparency (crt.sh) y añade únicamente nombres de host observados en certificados."
    inputs = ("domain",)
    sources = ("crt.sh · Certificate Transparency",)
    timeout = 45

    async def run(self, ctx):
        domain = _domain(ctx.value)
        status, data = await ctx.get_json(
            "https://crt.sh/",
            params={"q": "%." + domain, "output": "json"},
        )
        if status == 429:
            raise Skip("crt.sh limitó temporalmente la consulta.")
        if status != 200 or not isinstance(data, list):
            ctx.message = f"Certificate Transparency no devolvió datos válidos (HTTP {status})."
            return
        hosts = set()
        for row in data[:3000]:
            for item in str(row.get("name_value") or "").splitlines():
                host = item.strip().lower().lstrip("*.").rstrip(".")
                if host == domain or host.endswith("." + domain):
                    if re.fullmatch(r"[a-z0-9.-]{1,253}", host):
                        hosts.add(host)
        for host in sorted(hosts)[:250]:
            ctx.add("domain", host, {"Fuente": "crt.sh", "Tipo de evidencia": "Certificado público"}, rel="subdominio observado", pivot=False)
        ctx.enrich({"Subdominios observados en certificados": len(hosts), "Fuente de recolección": "crt.sh"})
        if not hosts:
            ctx.message = "No se encontraron subdominios en los certificados consultados."


@register
class CensysHost(Module):
    name = "censys_host"
    title = "Censys · Infraestructura pública"
    description = "Consulta el inventario de hosts de Censys para una IP o dominio y registra servicios observados y nombres DNS publicados."
    inputs = ("ip", "domain")
    keys = ("censys_id", "censys_secret")
    sources = ("Censys Hosts API v2",)
    timeout = 45

    async def run(self, ctx):
        value = ctx.value.strip().lower()
        if ctx.entity["type"] == "ip":
            import ipaddress
            try:
                addr = ipaddress.ip_address(value)
            except ValueError:
                raise Skip("La IP no es válida.")
            if not addr.is_global:
                raise Skip("Censys solo se consulta para IP públicas.")
            query = "ip: " + value
        else:
            domain = _domain(value)
            query = "dns.names: " + domain
        token = base64.b64encode((ctx.key("censys_id") + ":" + ctx.key("censys_secret")).encode()).decode()
        status, data = await ctx.get_json(
            "https://search.censys.io/api/v2/hosts/search",
            params={"q": query, "per_page": 25},
            headers={"Authorization": "Basic " + token, "Accept": "application/json"},
        )
        if status in (401, 403):
            raise Skip("Censys rechazó las credenciales o el plan no permite esta consulta.")
        if status == 429:
            raise Skip("Censys alcanzó el límite de consultas.")
        if status != 200 or not isinstance(data, dict):
            ctx.message = f"Censys respondió HTTP {status}; revisá el acceso a la API."
            return
        hits = data.get("result", {}).get("hits") or data.get("hits") or []
        count = 0
        all_services = []
        for hit in hits[:25]:
            ip = str(hit.get("ip") or hit.get("ip_address") or "").strip()
            if ip:
                ctx.add("ip", ip, {"Fuente": "Censys", "Observación": "Host publicado en Censys"}, rel="host observado", pivot=False)
                count += 1
            names = hit.get("dns", {}).get("names") or hit.get("names") or []
            for name in names[:30]:
                name = str(name).lower().strip().rstrip(".")
                if name and re.fullmatch(r"[a-z0-9.-]{1,253}", name):
                    ctx.add("domain", name, {"Fuente": "Censys"}, rel="nombre DNS observado", pivot=False)
                    count += 1
            services = []
            for service in (hit.get("services") or [])[:40]:
                port = service.get("port")
                protocol = service.get("transport_protocol") or service.get("protocol") or ""
                software = service.get("software") or []
                product = ", ".join(str(x.get("product") or x.get("vendor") or "") for x in software if isinstance(x, dict))
                services.append(f"{protocol}/{port}" + (f" · {product}" if product else ""))
            if ip and services:
                all_services.extend(f"{ip} · {service}" for service in services)
        ctx.enrich({"Censys: activos devueltos": len(hits), "Censys: elementos relacionados": count, "Censys: servicios observados": all_services[:80]})
        if not hits:
            ctx.message = "Censys no devolvió activos para el indicador consultado."
