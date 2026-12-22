import re
from datetime import datetime, timezone
from urllib.parse import quote

from .base import Module, Skip, register

BASE = "https://api.sociflux.com"


def _unwrap(value):
    if not isinstance(value, dict):
        return value
    for key in ("data", "result", "user", "profile", "item"):
        nested = value.get(key)
        if isinstance(nested, (dict, list)):
            return _unwrap(nested)
    return value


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


def _clean(value, limit=500):
    if isinstance(value, (str, int, float, bool)):
        return str(value)[:limit]
    return None


def _items(value):
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        for key in ("items", "posts", "videos", "aweme_list", "list"):
            if isinstance(value.get(key), list):
                return value[key]
    return []


def _date(value):
    if value in (None, ""):
        return None
    if isinstance(value, (int, float)):
        stamp = float(value)
        if stamp > 1e12:
            stamp /= 1000
        try:
            return datetime.fromtimestamp(stamp, timezone.utc).isoformat()
        except (ValueError, OSError, OverflowError):
            return None
    return str(value)[:40]



def _location_evidence(payload):
    data = _unwrap(payload)
    if not isinstance(data, dict):
        return {}
    aliases = {
        "País/región informada por proveedor": ("country", "country_name", "region", "region_name", "region_code", "country_code", "account_region", "register_region", "registration_region"),
        "País de registro informado": ("register_country", "registration_country", "create_country", "created_country", "account_country"),
        "Ciudad informada": ("city", "city_name", "region_city"),
        "Código de región": ("region_code", "country_code", "iso_code"),
    }
    result = {}
    for label, keys in aliases.items():
        clean = _clean(_walk(data, keys), 180)
        if clean:
            result[label] = clean
    if result:
        result["Tipo de dato"] = "Dato devuelto por el proveedor; no equivale a GPS ni acredita residencia."
        result["Fuente"] = "Sociflux TikTok Region API"
        result["Consultado UTC"] = datetime.now(timezone.utc).isoformat()
    return result

def _public_posts(payload, platform):
    out = []
    for post in _items(_unwrap(payload))[:20]:
        if not isinstance(post, dict):
            continue
        caption = _walk(post, ("desc", "caption", "text", "title"))
        created = _walk(post, ("create_time", "created_at", "taken_at", "timestamp", "published_at"))
        url = _walk(post, ("share_url", "web_url", "permalink", "url"))
        image = _walk(post, ("cover", "cover_url", "thumbnail", "display_url"))
        if isinstance(image, dict):
            image = _walk(image, ("url", "url_list", "src"))
        if isinstance(image, list):
            image = image[0] if image else None
        if isinstance(image, dict):
            image = _walk(image, ("url", "src"))
        row = {
            "Texto": _clean(caption, 700),
            "Fecha pública": _date(created),
            "URL": _clean(url, 500),
            "Imagen pública": _clean(image, 1000),
            "Me gusta": _walk(post, ("like_count", "digg_count", "likes")),
            "Comentarios": _walk(post, ("comment_count", "comments")),
            "Fuente": platform,
        }
        if any(v not in (None, "", [], {}) for v in row.values()):
            out.append(row)
    return out


@register
class SocifluxPublicProfiles(Module):
    name = "sociflux_public_profiles"
    title = "TikTok / Instagram · Sociflux"
    description = "Consulta perfiles y publicaciones públicas mediante la API oficial de Sociflux; conserva fuente, fecha y enlaces. No obtiene ubicación privada ni datos ocultos."
    inputs = ("username",)
    optional_keys = ("sociflux",)
    sources = ("Sociflux API · TikTok e Instagram",)
    timeout = 45

    async def _request(self, ctx, path, username):
        status, payload = await ctx.get_json(
            BASE + path,
            params={"username": username},
            headers={"Authorization": "Bearer " + ctx.key("sociflux"), "Accept": "application/json"},
        )
        if status == 401 or status == 403:
            raise Skip("Sociflux rechazó la clave o el plan no permite esta consulta.")
        if status == 429:
            raise Skip("Sociflux alcanzó el límite de consultas. Revisá la cuota de tu plan.")
        if status >= 500:
            raise Skip(f"Sociflux respondió con error {status}; no se guardaron datos incompletos.")
        if status != 200 or payload is None:
            return None
        if isinstance(payload, dict) and payload.get("error"):
            raise Skip("Sociflux informó un error: " + _clean(payload.get("error"), 180))
        return payload

    async def run(self, ctx):
        token = ctx.key("sociflux")
        if not token:
            raise Skip("Sociflux no está configurado. Añadí SOCIFLUX_API_KEY en Render para habilitar este proveedor.")
        username = ctx.value.strip().lstrip("@")
        if not re.fullmatch(r"[A-Za-z0-9._]{2,40}", username):
            raise Skip("El nombre de usuario no tiene un formato válido para TikTok/Instagram.")

        results = {}
        failures = []
        for platform, prefix in (("TikTok", "/v1/tiktok"), ("Instagram", "/v1/instagram")):
            profile = None
            posts = None
            region_payload = None
            try:
                profile = await self._request(ctx, prefix + "/profile", username)
                if profile is not None:
                    try:
                        posts = await self._request(ctx, prefix + "/posts", username)
                    except Skip as exc:
                        failures.append(platform + " publicaciones: " + str(exc))
                    if platform == "TikTok":
                        try:
                            region_payload = await self._request(ctx, "/v1/tiktok/region", username)
                        except Skip as exc:
                            failures.append("TikTok región: " + str(exc))
            except Skip as exc:
                failures.append(platform + ": " + str(exc))
            if profile is None:
                continue

            data = _unwrap(profile)
            name = _walk(data, ("nickname", "display_name", "full_name", "name"))
            bio = _walk(data, ("signature", "biography", "bio", "description"))
            avatar = _walk(data, ("avatar_larger", "avatar_url", "profile_pic_url_hd", "profile_pic_url", "avatar"))
            if isinstance(avatar, dict):
                avatar = _walk(avatar, ("url_list", "url", "src"))
            if isinstance(avatar, list):
                avatar = avatar[0] if avatar else None
            if isinstance(avatar, dict):
                avatar = _walk(avatar, ("url", "src"))
            creation = _walk(data, ("created_at", "create_time", "account_created_at", "creation_date", "date_joined"))
            location = _walk(data, ("location", "country", "region_name", "country_name"))
            location_details = _location_evidence(region_payload) if region_payload is not None else {}
            followers = _walk(data, ("follower_count", "followers_count", "followers"))
            following = _walk(data, ("following_count", "following"))
            likes = _walk(data, ("total_favorited", "heart_count", "likes_count"))
            verified = _walk(data, ("verified", "is_verified"))
            post_rows = _public_posts(posts, platform) if posts is not None else []
            results[platform] = {
                "Nombre público": _clean(name),
                "Biografía pública": _clean(bio, 1000),
                "Foto de perfil pública": _clean(avatar, 1000),
                "Seguidores": followers,
                "Siguiendo": following,
                "Me gusta totales": likes,
                "Verificada": verified,
                "Fecha de creación (si la API la expone)": _date(creation),
                "Ubicación declarada en el perfil": _clean(location, 180),
                "Ubicación devuelta por endpoint regional": location_details or None,
                "Publicaciones públicas": post_rows,
                "Perfil fuente": f"https://www.{platform.lower()}.com/@{quote(username)}" if platform == "TikTok" else f"https://www.instagram.com/{quote(username)}/",
                "Fuente API": "https://user.tikmatrix.com/api",
                "Consultado UTC": datetime.now(timezone.utc).isoformat(),
            }

        if not results:
            detail = " | ".join(failures[:3])
            raise Skip(detail or "Sociflux no devolvió perfiles públicos para ese usuario en TikTok o Instagram.")

        ctx.enrich({"Sociflux · Perfiles públicos": results})
        ctx.message = "Sociflux: " + ", ".join(
            f"{platform} ({len(data['Publicaciones públicas'])} publicaciones públicas)"
            for platform, data in results.items()
        )
        if failures:
            ctx.message += " · " + " | ".join(failures[:2])
