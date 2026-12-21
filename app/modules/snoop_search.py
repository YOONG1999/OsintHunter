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
        "Busca el alias en la base local de Snoop Project (base local completa), "
        "ejecutando el motor original en un proceso aislado y añadiendo los perfiles encontrados al caso."
    )
    inputs = ("username",)
    sources = ("Snoop Project · BDfull local",)
    timeout = 180
    deep = True

    async def run(self, ctx):
        username = ctx.value.strip().lstrip("@")
        if not re.fullmatch(r"[\w.\-]{2,40}", username, re.UNICODE):
            raise Skip("Snoop admite alias de 2 a 40 caracteres con letras, números, punto, guion y guion bajo.")

        repo_root = Path(__file__).resolve().parents[2]
        snoop_dir = repo_root / "vendor" / "snoop"
        script = snoop_dir / "snoop.py"
        if not script.is_file() or not (snoop_dir / "BDfull").is_file() or not (snoop_dir / "BDflag").is_file():
            raise Skip("La instalación de Snoop Full está incompleta: falta BDfull o un archivo del motor.")

        with tempfile.TemporaryDirectory(prefix="osinthunter-snoop-") as home:
            workdir = Path(home)
            source_code = script.read_text(encoding="utf-8")
            source_code = source_code.replace("BDdemo = snoopbanner.DB('BDdemo')", "BDdemo = snoopbanner.DB('BDfull')", 1)
            source_code = source_code.replace("BDdemo_new = BDdemo if len(BDdemo) < 404 else sys.exit()", "BDdemo_new = BDdemo", 1)
            if "BDdemo = snoopbanner.DB('BDfull')" not in source_code or "BDdemo_new = BDdemo" not in source_code:
                raise Skip("No se pudo preparar el motor de Snoop para cargar su base completa.")
            runner = workdir / "snoop.py"
            runner.write_text(source_code, encoding="utf-8")
            shutil.copy2(snoop_dir / "BDfull", workdir / "BDfull")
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
                sys.executable, str(runner), "--no-func", "--found-print",
                "--time-out", "5", "--pool", "8", "--base", "BDfull", username,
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

            report = Path(home) / ".snoop" / "results" / "nicknames" / "txt" / f"{username}.txt"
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
                        "Base": "Full local (BDfull)",
                        "_links": [["Abrir perfil", profile_url]],
                    },
                    rel="perfil encontrado por Snoop",
                    pivot=False,
                )
                found += 1

            ctx.enrich({
                "_snoop_resultados": found,
                "_snoop_base": "Full local (BDfull)",
            }, replace=True)
            ctx.enriched = found > 0
            ctx.message = (
                f"Snoop encontró {found} perfiles en su base completa."
                if found else "Snoop no encontró perfiles en su base completa."
            )
