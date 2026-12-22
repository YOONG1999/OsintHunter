import html
import json
import re
from datetime import datetime, timezone
from urllib.parse import quote

from .base import Module, Skip, register

UA = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                  "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Accept": "text/html,application/json;q=0.9,*/*;q=0.8",
    "Accept-Language": "es-AR,es;q=0.9,en;q=0.7",
}


def _decode(value):
    if not isinstance(value, str):
        return value
    return html.unescape(value)


def _walk(value, names):
    wanted = {name.lower() for name in names}
    if isinstance(value, dict):
        for key, item in value.items():
            if key.lower() in wanted and item not in (None, "", [], {}):
                return item
        for item in value.values():
            found = _walk(item, wanted)
            if found not in (None, "", [], {}):
                return found
    elif isinstance(value, list):
        for item in value:
            found = _walk(item, wanted)
            if found not in (None, "", [], {}):
                return found
    return None


def _date(value):
    if value in (None, ""):
        return None
    try:
        stamp = float(value)
        if stamp > 1e12:
            stamp /= 1000
        return datetime.fromtimestamp(stamp, timezone.utc).isoformat()
    except (TypeError, ValueError, OSError, OverflowError):
        return str(value)[:60]


def _json_scripts(page):
    patterns = (
        r"""<script[^>]+id=["']__UNIVERSAL_DATA_FOR_REHYDRATION__["'][^>]*>(.*?)</script>""",
        r"""<script[^>]+id=["']SIGI_STATE["'][^>]*>(.*?)</script>""",
        r"""<script[^>]+type=["']application/ld\\+json["'][^>]*>(.*?)</script>""",
    )
    found = []
    for pattern in patterns:
        for match in re.finditer(pattern, page, re.I | re.S):
            raw = _decode(match.group(1)).strip()
            try:
                found.append(json.loads(raw))
            except (ValueError, TypeError):
                continue
    return found


def _profile_data(payloads):
    for payload in payloads:
        user = _walk(payload, ("userInfo", "user", "author", "authorInfo"))
        stats = _walk(payload, ("stats", "statsV2", "userStats"))
        if isinstance(user, dict):
            return user, stats if isinstance(stats, dict) else {}
    return {}, {}


def _post_rows(payloads):
    rows = []
    seen = set()
    for payload in payloads:
        items = _walk(payload, ("itemList", "item_list", "items"))
        if not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, dict):
                continue
            video = item.get("video") if isinstance(item.get("video"), dict) else {}
            author = item.get("author") if isinstance(item.get("author"), dict) else {}
            item_id = str(item.get("id") or "")
            if not item_id or item_id in seen:
                continue
            seen.add(item_id)
            create_time = item.get("createTime") or item.get("create_time")
            place = item.get("poi") or item.get("locationCreated") or item.get("location")
            if isinstance(place, dict):
                place = place.get("name") or place.get("title") or place.get("address")
            stats = item.get("stats") if isinstance(item.get("stats"), dict) else {}
            rows.append({
                "Texto público": str(item.get("desc") or item.get("title") or "")[:600] or None,
                "Fecha de publicación": _date(create_time),
                "Ubicación etiquetada públicamente": str(place)[:180] if place else None,
                "Reproducciones": stats.get("playCount"),
                "Me gusta": stats.get("diggCount"),
                "Comentarios": stats.get("commentCount"),
                "URL": f"https://www.tiktok.com/@{quote(str(author.get('uniqueId') or ''))}/video/{item_id}",
            })
            if len(rows) >= 20:
                return rows
    return rows


@register
class TikTokPublicProfile(Module):
    name = "tiktok_public_profile"
    title = "TikTok · Perfil público directo"
    description = (
        "Lee únicamente la página pública y el oEmbed oficial de TikTok. "
        "Extrae metadatos visibles, métricas y ubicaciones etiquetadas si están presentes."
    )
    inputs = ("username",)
    sources = ("TikTok public profile page", "TikTok Creator Profile oEmbed")
    timeout = 35

    async def run(self, ctx):
        username = ctx.value.strip().lstrip("@")
        if not re.fullmatch(r"[A-Za-z0-9._]{2,24}", username):
            raise Skip("El alias no tiene un formato válido para TikTok.")

        profile_url = f"https://www.tiktok.com/@{quote(username)}"
        page_payloads = []
        page_status = None
        try:
            response = await ctx.http.get(profile_url, headers=UA, follow_redirects=True)
            page_status = response.status_code
            if response.status_code == 200:
                page_payloads = _json_scripts(response.text)
        except Exception:
            page_payloads = []

        user, stats = _profile_data(page_payloads)
        author = user.get("user") if isinstance(user.get("user"), dict) else user
        stats = stats or (user.get("stats") if isinstance(user.get("stats"), dict) else {})
        posts = _post_rows(page_payloads)

        embed = {}
        try:
            status, data = await ctx.get_json(
                "https://www.tiktok.com/oembed",
                params={"url": profile_url},
                headers=UA,
            )
            if status == 200 and isinstance(data, dict):
                embed = data
        except Exception:
            pass

        display_name = (
            author.get("nickname") or author.get("display_name")
            or embed.get("author_name")
        )
        bio = author.get("signature") or author.get("bio") or author.get("bio_description")
        avatar = author.get("avatarLarger") or author.get("avatarMedium") or author.get("avatar_url")
        country = (
            author.get("region") or author.get("country")
            or author.get("region_code") or author.get("account_region")
        )
        created = (
            author.get("createTime") or author.get("created_at")
            or author.get("account_created_at")
        )
        result = {
            "Usuario": username,
            "Nombre público": display_name,
            "Biografía pública": bio,
            "Foto de perfil pública": avatar,
            "Seguidores": stats.get("followerCount") or author.get("follower_count"),
            "Siguiendo": stats.get("followingCount") or author.get("following_count"),
            "Me gusta totales": stats.get("heartCount") or stats.get("heart"),
            "Cantidad de videos": stats.get("videoCount"),
            "Verificada": author.get("verified"),
            "País/región expuesto públicamente": country,
            "Fecha de creación expuesta públicamente": _date(created),
            "Publicaciones públicas detectadas": posts,
            "Perfil": profile_url,
            "Perfil oEmbed": embed.get("author_url"),
            "Nombre oEmbed": embed.get("author_name"),
            "Estado de página pública": page_status,
            "Consultado UTC": datetime.now(timezone.utc).isoformat(),
            "Nota de ubicación": (
                "Solo se muestra la región si TikTok la incluye en la respuesta pública. "
                "Las ubicaciones de publicaciones son etiquetas públicas, no la ubicación actual del usuario."
            ),
        }
        result = {key: value for key, value in result.items() if value not in (None, "", [], {})}
        if not any(key in result for key in ("Nombre público", "Biografía pública", "Seguidores", "Nombre oEmbed")):
            raise Skip(
                "TikTok no entregó metadatos suficientes para este perfil público. "
                "Puede requerir inicio de sesión, ser privado o limitar el acceso automatizado."
            )

        ctx.enrich({"TikTok · Perfil público directo": result})
        ctx.message = (
            f"TikTok: perfil público consultado"
            + (f", {len(posts)} publicaciones detectadas" if posts else "")
            + (" · datos parciales desde oEmbed" if not user else "")
        )
