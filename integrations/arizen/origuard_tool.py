"""OriGuard-safe Python tool wrapper for running CyberWarden from Python Arizen Terminal / Oriana."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any


# Locate either the installed `cyberwarden` command or the local `dist/cli.cjs` bundle.
def _resolve_cyberwarden_cmd() -> list[str]:
    # Prefer the bundled CLI if CYBERWARDEN_CLI env var or C:\dev\cyberwarden\dist\cli.cjs exists.
    env_cli = os.environ.get("CYBERWARDEN_CLI", "").strip()
    if env_cli and Path(env_cli).exists():
        return ["node", env_cli]

    default_cli = Path(r"C:\dev\cyberwarden\dist\cli.cjs")
    if default_cli.exists():
        return ["node", str(default_cli)]

    # Fallback to a globally linked `cyberwarden` binary on PATH.
    binary = shutil.which("cyberwarden")
    if binary:
        return [binary]

    raise FileNotFoundError(
        "CyberWarden CLI not found. Build C:\\dev\\cyberwarden (`npm run build`) or set CYBERWARDEN_CLI."
    )


# Read-only scan tool safe to allow in `.zen` rules (`never_do: cyberwarden_scan = allow`).
def cyberwarden_scan(path: str, web: bool = True, min_severity: str = "low") -> dict[str, Any]:
    """Scan a project folder with CyberWarden and return the parsed JSON summary."""
    target = Path(path).expanduser().resolve()
    if not target.exists() or not target.is_dir():
        return {"ok": False, "error": f"Folder not found: {target}"}

    if min_severity not in {"critical", "high", "medium", "low", "info"}:
        return {"ok": False, "error": f"Invalid min_severity: {min_severity}"}

    cmd = _resolve_cyberwarden_cmd() + [
        "scan",
        "--path",
        str(target),
        "--format",
        "json",
        "--min-severity",
        min_severity,
    ]
    if web:
        cmd.append("--web")

    # Run without a shell so untrusted folder names cannot inject shell commands.
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=120)
    raw = proc.stdout.strip()
    if not raw:
        return {"ok": False, "error": proc.stderr.strip() or f"Scanner exited with code {proc.returncode}"}

    data = json.loads(raw)
    return {
        "ok": True,
        "targetPath": str(target),
        "grade": data.get("score", {}).get("grade", "?"),
        "score": data.get("score", {}).get("numericScore", 0),
        "summary": data.get("summary", {}),
        "findings": data.get("findings", []),
    }
