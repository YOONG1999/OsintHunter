import asyncio
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlparse

from .base import Module, Skip, register


@register
class SnoopUsernameSearch(Module):
    name = "snoop_username_search"
    title = "Snoop Project"
    description = (
        "Busca el alias en la base local de Snoop Project (versión demo incluida), "
        "ejecutando el motor original en un proceso aislado y añadiendo los perfiles encontrados al caso."
    )
    inputs = ("username",)
    sources = ("Snoop Project · base demo local",)
    timeout = 180
    deep = True

    async def run(self, ctx):
        username = ctx.value.strip().lstrip("@")
        if not re.fullmatch(r"[\w.\-]{2,40}", username, re.UNICODE):
            raise Skip("Snoop admite alias de 2 a 40 caracteres con letras, números, punto, guion y guion bajo.")

        repo_root = Path(__file__).resolve().parents[2]
        snoop_dir = repo_root / "vendor" / "snoop"
        script = snoop_dir / "snoop.py"
        if not script.is_file() or not (snoop_dir / "BDdemo").is_file() or not (snoop_dir / "BDflag").is_file():
            raise Skip("La instalación local de Snoop está incompleta.")

        with tempfile.TemporaryDirectory(prefix="osinthunter-snoop-") as home:
            workdir = Path(home)
            shutil.copy2(snoop_dir / "BDdemo", workdir / "BDdemo")
            shutil.copy2(snoop_dir / "BDflag", workdir / "BDflag")
            env = os.environ.copy()
            env.update({
                "HOME": home,
                "LANG": "C.UTF-8",
                "LC_ALL": "C.UTF-8",
                "PYTHONIOENCODING": "utf-8",
                "PYTHONUTF8": "1",
                "PYTHONPATH": str(snoop_dir),
            })
            command = [
                sys.executable, str(script), "--no-func", "--found-print",
                "--time-out", "5", username,
            ]
            process = await asyncio.create_subprocess_exec(
                *command,
                cwd=str(workdir),
                env=env,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
                start_new_session=True,
            )
            try:
                output, _ = await asyncio.wait_for(process.communicate(), timeout=150)
            except asyncio.TimeoutError:
                process.kill()
                await process.communicate()
                raise Skip("Snoop superó el límite de 150 segundos; podés volver a intentarlo más tarde.")

            report = workdir / "results" / "nicknames" / "txt" / f"{username}.txt"
            if not report.is_file():
                excerpt = (output or b"").decode("utf-8", "replace")[-1200:]
                if "deactivado" in excerpt.lower():
                    raise Skip("La versión de Snoop indica que su licencia demo venció.")
                if process.returncode not in (0, None):
                    raise Skip("Snoop no pudo completar la búsqueda. Revisá dependencias y conectividad del servidor.")
                ctx.message = "Snoop terminó sin generar un informe de perfiles."
                return

            content = report.read_text(encoding="utf-8", errors="replace")
            found = 0
            for line in content.splitlines():
                match = re.search(r"https?://[^\s<>\"']+", line)
                if not match:
                    continue
                profile_url = match.group(0).rstrip(".,;)")
                parsed = urlparse(profile_url)
                if parsed.scheme not in ("http", "https") or not parsed.hostname:
                    continue
                parts = [part.strip() for part in line.split("|")]
                country = parts[0] if len(parts) > 2 else None
                platform = parts[1] if len(parts) > 2 else parsed.hostname
                ctx.add(
                    "account",
                    profile_url,
                    {
                        "Plataforma": platform,
                        "Usuario": username,
                        "País (Snoop)": country,
                        "Motor": "Snoop Project",
                        "Base": "Demo local",
                        "_links": [["Abrir perfil", profile_url]],
                    },
                    rel="perfil encontrado por Snoop",
                    pivot=False,
                )
                found += 1

            ctx.enrich({
                "_snoop_resultados": found,
                "_snoop_base": "Demo local",
            }, replace=True)
            ctx.enriched = found > 0
            ctx.message = (
                f"Snoop encontró {found} perfiles en su base demo."
                if found else "Snoop no encontró perfiles en su base demo."
            )
