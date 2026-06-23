"""
guards.py — funciones de seguridad PURAS (sin dependencias) para el MCP server.

Separadas a proposito: un servidor MCP da a un LLM acceso a BD/red/disco, asi que
cada tool lleva una compuerta. Aqui viven esas compuertas, sin importar `mcp`, para
poder testearlas con pytest sin levantar el servidor (ver tests/test_guards.py).
"""
from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import urlparse

# Palabras que indican escritura/DDL. Word-boundaries: NO matchean columnas como
# created_at / deleted_at / update_time (el "_" es char de palabra -> sin frontera).
_WRITE_RE = re.compile(
    r"\b(insert|update|delete|drop|alter|create|truncate|grant|revoke|merge|"
    r"copy|vacuum|reindex|call|do|comment)\b",
    re.IGNORECASE,
)


def is_safe_select(sql: str) -> bool:
    """True solo si `sql` es UNA consulta de lectura (SELECT/WITH), sin statements
    apilados ni palabras de escritura. Es defensa-en-profundidad: el server ademas
    abre la conexion en modo READ ONLY."""
    if not sql or not sql.strip():
        return False
    s = sql.strip().rstrip(";").strip()
    low = s.lower()
    if not (low.startswith("select") or low.startswith("with")):
        return False
    if ";" in s:  # no permitir statements apilados (SELECT ...; DROP ...)
        return False
    if _WRITE_RE.search(low):  # bloquea WITH x AS (DELETE ...) y similares
        return False
    return True


def safe_path(root: str | Path, requested: str | Path) -> Path:
    """Resuelve `requested` DENTRO de `root` o lanza ValueError. Bloquea path
    traversal (../, rutas absolutas, symlinks que escapan)."""
    root_p = Path(root).resolve()
    target = (root_p / requested).resolve()
    if target == root_p or root_p in target.parents:
        return target
    raise ValueError(f"ruta fuera del root permitido: {requested!r}")


def is_allowed_url(url: str, allowlist: list[str] | None = None) -> bool:
    """True si `url` es http(s) y (si hay allowlist) su host esta en ella.
    Bloquea esquemas no-web (file://, gopher://) y, si la allowlist esta vacia,
    rechaza por defecto (deny-by-default) para no convertir el server en un SSRF
    abierto."""
    try:
        u = urlparse(url)
    except Exception:
        return False
    if u.scheme not in ("http", "https") or not u.hostname:
        return False
    if not allowlist:  # deny-by-default: sin allowlist, no se permite nada
        return False
    host = u.hostname.lower()
    return any(host == a.lower() or host.endswith("." + a.lower()) for a in allowlist)
