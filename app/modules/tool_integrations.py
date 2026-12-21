"""Conectores de motores OSINT externos. Los servicios remotos deben estar bajo control del operador."""
import asyncio
import ipaddress
import os
import re
from urllib.parse import urlparse

import httpx

from .base import Module, Skip, register


def _domain(value: str) -> str:
    value = (value or "").strip().lower().rstrip(".")
    value = re.sub(r"^https?://", "", value).split("/", 1)[0].split(":", 1)[0]
    if not re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", value):
        raise Skip("Se requiere un dominio válido.")
    return value


def _service_url(env_name: str) -> str:
    raw = (os.environ.get(env_name) or "").strip().rstrip("/")
    if not raw:
        raise Skip(f"Falta configurar {env_name} en el servicio de OsintHunter.")
    parsed = urlparse(raw)
    host = (parsed.hostname or "").lower()
    private_host = host in ("localhost", "127.0.0.1") or host.endswith(".internal") or host.endswith(".render.internal")
    if parsed.scheme != "https" and not private_host:
        raise Skip(f"{env_name} debe usar HTTPS o una dirección privada interna.")
    if not parsed.netloc:
        raise Skip(f"{env_name} no es una URL válida.")
    return raw


@register
class TheHarvesterEngine(Module):
    name = "theharvester_engine"
    title = "theHarvester · Recolección pasiva"
    description = "Ejecuta theHarvester real mediante su API REST privada y normaliza los hallazgos en el caso. Requiere un servicio theHarvester desplegado y autorizado."
    inputs = ("domain",)
    keys = ("theharvester_api",)
    sources = ("theHarvester REST API",)
    timeout = 180

    async def run(self, ctx):
        domain = _domain(ctx.value)
        base = _service_url("THEHARVESTER_URL")
        headers = {"X-API-Key": ctx.require_key("theharvester_api"), "Accept": "application/json"}
        payload = {"target": domain, "sources": ["crtsh", "certspotter", "commoncrawl"], "limit": 150, "source_workers": 3, "deadline_seconds": 150}
        response = await ctx.http.post(base + "/api/v1/runs", headers=headers, json=payload, timeout=30)
        status = response.status_code
        try:
            submitted = response.json()
        except ValueError:
            submitted = None
        if status in (401, 403):
            raise Skip("theHarvester rechazó la API key.")
        if status == 404:
            raise Skip("No se encontró la API /api/v1/runs. Revisá la versión de theHarvester.")
        if status not in (200, 201, 202) or not isinstance(submitted, dict) or not submitted.get("run_id"):
            raise Skip(f"theHarvester no pudo iniciar la ejecución (HTTP {status}).")
        run_id = str(submitted["run_id"])
        final = None
        for _ in range(30):
            await asyncio.sleep(3)
            st, current = await ctx.get_json(base + "/api/v1/runs/" + run_id, headers=headers, timeout=20)
            if st != 200 or not isinstance(current, dict):
                continue
            state = str(current.get("status") or "").lower()
            if state in ("completed", "complete", "finished", "succeeded", "success"):
                final = current
                break
            if state in ("failed", "error", "cancelled", "canceled"):
                raise Skip(f"theHarvester terminó con estado: {state}.")
        if final is None:
            raise Skip("theHarvester sigue procesando o no respondió dentro del límite; revisá el servicio externo.")
        results = final.get("results") or final.get("findings") or []
        counts = {"domain": 0, "email": 0, "ip": 0, "url": 0}
        for item in results[:500]:
            if not isinstance(item, dict):
                continue
            kind = str(item.get("type") or item.get("kind") or "").lower()
            value = str(item.get("value") or item.get("data") or "").strip()
            if not value:
                continue
            if kind in ("subdomain", "hostname", "host", "domain", "domains"):
                host = value.lower().rstrip(".")
                if host == domain or host.endswith("." + domain):
                    ctx.add("domain", host, {"Fuente": "theHarvester", "Evidencia": item.get("source") or "Fuente pasiva"}, rel="subdominio observado", pivot=False)
                    counts["domain"] += 1
            elif kind in ("email", "emails"):
                if re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", value):
                    ctx.add("email", value.lower(), {"Fuente": "theHarvester", "Evidencia": item.get("source") or "Fuente pasiva"}, rel="email publicado", pivot=False)
                    counts["email"] += 1
            elif kind in ("ip", "ipv4", "ipv6"):
                try:
                    addr = ipaddress.ip_address(value)
                    if addr.is_global:
                        ctx.add("ip", value, {"Fuente": "theHarvester"}, rel="IP observada", pivot=False)
                        counts["ip"] += 1
                except ValueError:
                    pass
            elif kind in ("url", "urls"):
                parsed = urlparse(value)
                if parsed.scheme in ("http", "https") and parsed.hostname and (parsed.hostname == domain or parsed.hostname.endswith("." + domain)):
                    ctx.add("url", value, {"Fuente": "theHarvester"}, rel="URL publicada", pivot=False)
                    counts["url"] += 1
        ctx.enrich({"theHarvester: ejecución": run_id, "theHarvester: estado": final.get("evidence_status") or final.get("status"), "theHarvester: resultados normalizados": counts})
        if not any(counts.values()):
            ctx.message = "theHarvester terminó, pero no devolvió hallazgos compatibles para importar."


@register
class SpiderFootEngine(Module):
    name = "spiderfoot_engine"
    title = "SpiderFoot · Correlación OSINT"
    description = "Envía un objetivo a una instancia privada de SpiderFoot y agrega eventos pasivos compatibles al grafo. No activa escaneos de puertos ni módulos intrusivos."
    inputs = ("domain", "ip")
    sources = ("SpiderFoot API",)
    timeout = 240

    async def run(self, ctx):
        target = ctx.value.strip()
        if ctx.entity["type"] == "domain":
            target = _domain(target)
            target_type = "INTERNET_NAME"
        else:
            try:
                addr = ipaddress.ip_address(target)
            except ValueError:
                raise Skip("La IP no es válida.")
            if not addr.is_global:
                raise Skip("SpiderFoot solo acepta IP públicas en este módulo.")
            target_type = "IP_ADDRESS"
        base = _service_url("SPIDERFOOT_URL")
        headers = {"Accept": "application/json"}
        scan_name = "OsintHunter-" + re.sub(r"[^a-zA-Z0-9.-]", "-", target)[:80]
        payload = {"scanname": scan_name, "scantarget": target, "modulelist": "sfp_crt,sfp_whois,sfp_dnsresolve"}
        response = await ctx.http.post(base + "/api/startscan", headers=headers, data=payload, timeout=30)
        status = response.status_code
        try:
            started = response.json()
        except ValueError:
            started = None
        if status not in (200, 201, 202) or not isinstance(started, dict):
            raise Skip(f"SpiderFoot no pudo iniciar el análisis (HTTP {status}).")
        scan_id = str(started.get("scan_id") or started.get("id") or started.get("scanId") or "")
        if not scan_id:
            raise Skip("SpiderFoot no devolvió un identificador de análisis reconocible.")
        final_status = ""
        for _ in range(40):
            await asyncio.sleep(3)
            st, info = await ctx.get_json(base + "/api/scanstatus", params={"id": scan_id}, headers=headers, timeout=20)
            if st == 200 and isinstance(info, dict):
                final_status = str(info.get("status") or info.get("scanstatus") or "").upper()
                if final_status in ("FINISHED", "ERROR-FAILED", "ABORTED"):
                    break
        if final_status != "FINISHED":
            raise Skip("SpiderFoot no terminó dentro del tiempo permitido o informó un error.")
        st, rows = await ctx.get_json(base + "/api/scaneventresults", params={"id": scan_id}, headers=headers, timeout=40)
        if st != 200 or not isinstance(rows, list):
            raise Skip("SpiderFoot terminó, pero no se pudieron recuperar sus eventos.")
        imported = 0
        for row in rows[:600]:
            if not isinstance(row, dict):
                continue
            event_type = str(row.get("type") or row.get("eventType") or "").upper()
            data = str(row.get("data") or row.get("eventData") or "").strip()
            source = str(row.get("module") or row.get("source") or "SpiderFoot")
            if not data:
                continue
            if event_type in ("INTERNET_NAME", "DOMAIN_NAME", "DOMAIN", "DNS_NAME"):
                host = data.lower().rstrip(".")
                if ctx.entity["type"] == "domain" and (host == target or host.endswith("." + target)):
                    ctx.add("domain", host, {"Fuente": "SpiderFoot", "Módulo": source}, rel="host relacionado observado", pivot=False)
                    imported += 1
            elif event_type in ("IP_ADDRESS", "IPV4_ADDRESS", "IPV6_ADDRESS"):
                try:
                    addr = ipaddress.ip_address(data)
                    if addr.is_global:
                        ctx.add("ip", data, {"Fuente": "SpiderFoot", "Módulo": source}, rel="IP observada", pivot=False)
                        imported += 1
                except ValueError:
                    pass
            elif event_type in ("EMAILADDR", "EMAIL_ADDRESS"):
                if re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", data):
                    ctx.add("email", data.lower(), {"Fuente": "SpiderFoot", "Módulo": source}, rel="email publicado", pivot=False)
                    imported += 1
        ctx.enrich({"SpiderFoot: análisis": scan_id, "SpiderFoot: estado": final_status, "SpiderFoot: eventos revisados": len(rows), "SpiderFoot: entidades importadas": imported})
        if not imported:
            ctx.message = "SpiderFoot terminó sin eventos compatibles para importar."
