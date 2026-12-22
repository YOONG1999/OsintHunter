import asyncio
import re
from collections import Counter
from datetime import datetime, timezone

from hikerapi import Client

from .base import Module, Skip, register


def _normalize(value):
    if isinstance(value, list):
        return [_normalize(item) for item in value]
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            clean_key = re.sub(r"^1[a-z](?=[a-z_])", "", key)
            result[clean_key] = _normalize(item)
        if "pk" not in result and "id" in result and "username" in result:
            result["pk"] = result["id"]
        return result
    return value


def _text(value):
    if isinstance(value, dict):
        return str(value.get("text") or "")
    return str(value or "")


def _date(value):
    if value in (None, ""):
        return None
    try:
        stamp = float(value)
        if stamp > 1e11:
            stamp /= 1000
        return datetime.fromtimestamp(stamp, timezone.utc)
    except (TypeError, ValueError, OSError):
        return None


def _location_name(location):
    if not isinstance(location, dict):
        return None
    name = location.get("name") or location.get("title")
    city = location.get("city") or location.get("address")
    parts = [str(part).strip() for part in (name, city) if part and str(part).strip()]
    return ", ".join(dict.fromkeys(parts))[:180] or None


class _InstagramLookup:
    def __init__(self, token, username):
        self.client = Client(token=token)
        self.username = username.lstrip("@").strip()
        self.profile = {}
        self.posts = []

    def run(self):
        profile_result = self.client.user_by_username_v2(self.username)
        if not isinstance(profile_result, dict) or profile_result.get("error") or profile_result.get("detail"):
            detail = (profile_result or {}).get("error") or (profile_result or {}).get("detail") or "Instagram no devolvió un perfil válido."
            raise RuntimeError(str(detail)[:240])
        self.profile = _normalize(profile_result.get("user") or {})
        if not self.profile.get("pk"):
            raise RuntimeError("No se pudo resolver el identificador público del perfil.")

        if not self.profile.get("is_private"):
            cursor = None
            while len(self.posts) < 40:
                page = self.client.user_medias_g2(
                    self.profile["pk"],
                    **({"next_page_id": cursor} if cursor else {})
                )
                if not isinstance(page, dict) or page.get("error"):
                    break
                response = page.get("response") or {}
                items = response.get("items") or []
                if not items:
                    break
                self.posts.extend(_normalize(items))
                cursor = page.get("next_page_id")
                if not cursor:
                    break
                if len(self.posts) >= 40:
                    self.posts = self.posts[:40]
                    break

        about = {}
        about_method = getattr(self.client, "user_about_gql", None)
        if callable(about_method):
            try:
                raw_about = about_method(id=str(self.profile["pk"])) or {}
                about = _normalize(raw_about)
                for key in ("about", "user", "data", "result"):
                    nested = about.get(key) if isinstance(about, dict) else None
                    if isinstance(nested, dict):
                        about = nested
                if not isinstance(about, dict):
                    about = {}
            except Exception:
                about = {}

        return self._compile(about)

    def _compile(self, about):
        profile = self.profile
        hashtags = Counter()
        locations = Counter()
        weekdays = Counter()
        hours = Counter()
        captions = []
        likes = []
        comments = []
        commenters = Counter()
        media_types = Counter()

        for post in self.posts:
            caption = _text(post.get("caption"))
            if caption:
                captions.append(caption[:500])
                hashtags.update(re.findall(r"(?<!\w)#([\w\u00C0-\u024F]+)", caption))
            likes.append(int(post.get("like_count") or 0))
            comments.append(int(post.get("comment_count") or 0))
            # Sólo autores de comentarios que la fuente ya incluye en publicaciones públicas.
            # No se consultan seguidores, mensajes ni interacciones privadas.
            visible_comments = (
                post.get("preview_comments")
                or post.get("comments_preview")
                or post.get("comments")
                or []
            )
            for comment in visible_comments:
                if not isinstance(comment, dict):
                    continue
                author = comment.get("user") or comment.get("owner") or {}
                handle = author.get("username") or author.get("user_name")
                if handle:
                    commenters[str(handle).lstrip("@")] += 1
            media_types[str(post.get("product_type") or post.get("media_type") or "unknown")] += 1
            location = _location_name(post.get("location"))
            if location:
                locations[location] += 1
            published = _date(post.get("taken_at"))
            if published:
                weekdays[published.strftime("%A")] += 1
                hours[published.strftime("%H:00")] += 1

        summary = {
            "username": self.username,
            "full_name": profile.get("full_name"),
            "profile_photo_url": profile.get("profile_pic_url_hd") or profile.get("profile_pic_url") or profile.get("hd_profile_pic_url_info", {}).get("url"),
            "biography": profile.get("biography"),
            "is_private": bool(profile.get("is_private")),
            "is_verified": bool(profile.get("is_verified")),
            "is_business": bool(profile.get("is_business")),
            "followers": profile.get("follower_count"),
            "following": profile.get("following_count"),
            "publications": profile.get("media_count"),
            "external_url": profile.get("external_url"),
            "public_bio_links": [
                item.get("url") or item.get("lynx_url")
                for item in (profile.get("bio_links") or [])
                if isinstance(item, dict) and (item.get("url") or item.get("lynx_url"))
            ],
            "account_country": about.get("country") or about.get("account_country") or profile.get("account_country"),
            "account_creation_date": about.get("date") or about.get("date_joined") or about.get("created_at"),
            "account_based_in": about.get("account_based_in") or about.get("account_based_in_country") or profile.get("account_based_in") or profile.get("account_based_in_country"),
            "account_last_update_country": about.get("last_update_country") or about.get("last_updated_country") or profile.get("last_update_country") or profile.get("last_updated_country"),
            "account_last_update_date": about.get("last_update_date") or about.get("last_updated_at") or profile.get("last_update_date") or profile.get("last_updated_at"),
            "username_changes_count": about.get("former_usernames"),
            "public_posts_analyzed": len(self.posts),
            "hashtags": [{"tag": tag, "count": count} for tag, count in hashtags.most_common(30)],
            "locations": [{"name": name, "posts": count} for name, count in locations.most_common(20)],
            "posting_weekdays_utc": dict(weekdays),
            "posting_hours_utc": dict(hours),
            "average_likes": round(sum(likes) / len(likes), 2) if likes else None,
            "average_comments": round(sum(comments) / len(comments), 2) if comments else None,
            "public_commenters": [
                {"username": username, "visible_comments": count}
                for username, count in commenters.most_common(20)
            ],
            "public_commenters_note": (
                "Ranking basado exclusivamente en autores de comentarios que la fuente incluyó "
                "en las publicaciones públicas; no representa todas las interacciones."
            ),
            "media_types": dict(media_types),
            "recent_captions": captions[:20],
            "source": "Osintgram-compatible HikerAPI adapter",
            "scope": "Información visible públicamente; hasta 40 publicaciones recientes.",
        }
        return summary

    def execute(self):
        try:
            return self.run()
        finally:
            self.close()

    def close(self):
        http_client = getattr(self.client, "_client", None)
        close = getattr(http_client, "close", None)
        if callable(close):
            close()


@register
class InstagramOsintModule(Module):
    name = "instagram_osintgram"
    title = "Instagram OSINT (Osintgram)"
    description = "Analiza perfiles públicos, biografía, enlaces, métricas, hashtags, publicaciones recientes, horarios y ubicaciones etiquetadas."
    inputs = ("username",)
    keys = ("hikerapi",)
    sources = ("Instagram público mediante HikerAPI",)
    timeout = 90

    async def run(self, ctx):
        token = ctx.require_key("hikerapi")
        username = ctx.value.lstrip("@").strip()
        if not re.fullmatch(r"[A-Za-z0-9._]{1,30}", username):
            raise Skip("El usuario de Instagram no tiene un formato válido.")

        lookup = _InstagramLookup(token, username)
        try:
            result = await asyncio.to_thread(lookup.execute)
        except asyncio.TimeoutError as exc:
            raise Skip("Instagram tardó demasiado en responder. Probá nuevamente más tarde.") from exc
        except Exception as exc:
            message = str(exc)
            if "private" in message.lower() or "privad" in message.lower():
                raise Skip("El perfil es privado. No se intenta acceder a contenido restringido.") from exc
            raise Skip(f"Osintgram no pudo completar la consulta: {message[:220]}") from exc

        attrs = {
            "_avatar": result.get("profile_photo_url"),
            "Instagram OSINT": result,
            "Instagram URL": f"https://www.instagram.com/{username}/",
            "Fuente Instagram": "Osintgram / HikerAPI",
        }
        ctx.enrich(attrs)
        for place in result.get("locations") or []:
            name = place.get("name")
            if name:
                ctx.add(
                    "location",
                    name,
                    {"Publicaciones etiquetadas": place.get("posts"), "Fuente": "Instagram público"},
                    rel="ubicación etiquetada",
                    pivot=False,
                )
        ctx.message = (
            f"Instagram: perfil @{username}; "
            f"{result.get('public_posts_analyzed', 0)} publicaciones públicas analizadas."
        )
