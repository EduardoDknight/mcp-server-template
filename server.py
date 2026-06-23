"""
server.py — MCP server template (Atelier).

Un servidor MCP (Model Context Protocol) minimo, correcto y SEGURO que expone tres
tools de ejemplo a cualquier cliente MCP (Claude Desktop, Claude Code, etc.):

  - db_query   : consulta SQL de SOLO LECTURA contra PostgreSQL (DATABASE_URL).
  - http_get   : GET HTTP con allowlist de hosts (anti-SSRF, deny-by-default).
  - read_file  : leer un archivo DENTRO de un root configurado (anti path-traversal).

Cada tool lleva su compuerta de seguridad (modulo `guards.py`, testeado aparte).
Esa es la idea del template: no solo "como exponer una tool", sino "como exponerla
sin abrirte un agujero" — porque un MCP server le da a un LLM manos reales.

Config por entorno (.env.example):
  DATABASE_URL        dsn postgres para db_query
  MCP_FILES_ROOT      carpeta raiz permitida para read_file (default: ./data)
  MCP_URL_ALLOWLIST   hosts separados por coma para http_get (ej: api.github.com,example.com)
  MCP_DB_MAX_ROWS     tope de filas devueltas (default 200)
  MCP_HTTP_MAX_BYTES  tope de bytes de http_get (default 200000)
  MCP_TRANSPORT       stdio (default) | streamable-http

Correr:
  pip install -e .
  python server.py                 # stdio (para Claude Desktop / Claude Code)
  MCP_TRANSPORT=streamable-http python server.py
"""
from __future__ import annotations

import json
import os
import urllib.request

from mcp.server.fastmcp import FastMCP

from guards import is_allowed_url, is_safe_select, safe_path

mcp = FastMCP("atelier-mcp-template")


@mcp.tool()
def db_query(sql: str) -> str:
    """Ejecuta una consulta SQL de SOLO LECTURA (SELECT/WITH) contra DATABASE_URL y
    devuelve las filas como JSON. Rechaza cualquier escritura. Usalo para que el
    modelo consulte datos sin poder modificarlos."""
    if not is_safe_select(sql):
        return "ERROR: solo se permiten consultas de lectura (SELECT / WITH), sin ';' apilado."
    dsn = os.environ.get("DATABASE_URL")
    if not dsn:
        return "ERROR: DATABASE_URL no configurado."
    try:
        import psycopg2
        from psycopg2.extras import RealDictCursor
    except ImportError:
        return "ERROR: instala psycopg2-binary para usar db_query."
    max_rows = int(os.environ.get("MCP_DB_MAX_ROWS", "200"))
    try:
        conn = psycopg2.connect(dsn)
        conn.set_session(readonly=True, autocommit=True)  # enforcement real, no solo el regex
        try:
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute(sql)
                rows = cur.fetchmany(max_rows)
        finally:
            conn.close()
    except Exception as e:
        return f"ERROR de BD: {type(e).__name__}: {e}"
    return json.dumps(rows, default=str, ensure_ascii=False, indent=2)


@mcp.tool()
def http_get(url: str) -> str:
    """Hace un GET a `url` (solo http/https y solo hosts en MCP_URL_ALLOWLIST) y
    devuelve el cuerpo como texto (truncado). Deny-by-default: sin allowlist no
    permite nada (evita SSRF)."""
    allowlist = [h.strip() for h in os.environ.get("MCP_URL_ALLOWLIST", "").split(",") if h.strip()]
    if not is_allowed_url(url, allowlist):
        return ("ERROR: url no permitida. Debe ser http/https y su host estar en "
                "MCP_URL_ALLOWLIST (deny-by-default).")
    max_bytes = int(os.environ.get("MCP_HTTP_MAX_BYTES", "200000"))
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "atelier-mcp-template/1.0"})
        with urllib.request.urlopen(req, timeout=20) as r:
            data = r.read(max_bytes)
    except Exception as e:
        return f"ERROR de red: {type(e).__name__}: {e}"
    return data.decode("utf-8", errors="replace")


@mcp.tool()
def read_file(path: str) -> str:
    """Lee un archivo de texto DENTRO de MCP_FILES_ROOT (default ./data) y lo
    devuelve (truncado). Bloquea path-traversal (../, rutas absolutas)."""
    root = os.environ.get("MCP_FILES_ROOT", "./data")
    max_bytes = int(os.environ.get("MCP_FILE_MAX_BYTES", "100000"))
    try:
        target = safe_path(root, path)
    except ValueError as e:
        return f"ERROR: {e}"
    if not target.is_file():
        return f"ERROR: no es un archivo: {path}"
    try:
        return target.read_text(encoding="utf-8", errors="replace")[:max_bytes]
    except Exception as e:
        return f"ERROR al leer: {type(e).__name__}: {e}"


if __name__ == "__main__":
    transport = os.environ.get("MCP_TRANSPORT", "stdio")
    mcp.run(transport=transport)
