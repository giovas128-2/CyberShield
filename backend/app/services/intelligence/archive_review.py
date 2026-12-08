"""Escaneo defensivo real de proyectos ZIP, sin extracción en disco ni ejecución.

Las reglas marcan coincidencias preliminares; la IA local opcional revisa
fragmentos acotados solo cuando la persona lo autoriza. Nunca se envían a la nube.
"""
import base64
import binascii
from io import BytesIO
import json
import os
import re
import stat
import zipfile
from typing import Any

from app.services.intelligence.project_structure import build_project_map
from app.services.intelligence.code_review import (
    MAX_BYTES_PER_FILE, MAX_FILES, MAX_TOTAL,
    is_allowed, scan_sources,
)

MAX_ZIP_BYTES = 8_000_000
MAX_ZIP_MEMBERS = 4_000
MAX_PROJECT_FILES = 160
MAX_PROJECT_SOURCE_BYTES = 3_000_000
MAX_FINDINGS_RETURNED = 150

def decode_archive(value: str) -> bytes:
    if not isinstance(value, str) or len(value) > ((MAX_ZIP_BYTES + 2) // 3 * 4 + 4):
        raise ValueError("El ZIP supera el límite de 8 MB")
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ValueError("El archivo ZIP tiene una codificación inválida") from exc
    if not raw or len(raw) > MAX_ZIP_BYTES:
        raise ValueError("El ZIP debe pesar entre 1 byte y 8 MB")
    return raw

def _safe_archive_path(path: str) -> str:
    if not isinstance(path, str) or not path or "\x00" in path:
        raise ValueError("Nombre de archivo inválido dentro del ZIP")
    normalized = path.replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    if not normalized:
        raise ValueError("Nombre de archivo inválido dentro del ZIP")
    parts = normalized.split("/")
    if normalized.startswith("/") or re.match(r"^[A-Za-z]:", normalized) or ".." in parts or "." in parts:
        raise ValueError("ZIP rechazado: se detectó una ruta insegura")
    return normalized

def load_zip_sources(raw: bytes) -> tuple[list[dict[str, str]], dict[str, int]]:
    if not isinstance(raw, bytes) or not raw or len(raw) > MAX_ZIP_BYTES:
        raise ValueError("El ZIP supera el límite de 8 MB")
    source_files: list[dict[str, str]] = []
    counts = {"zip_entries":0, "skipped_noncode":0, "skipped_oversized":0, "skipped_binary":0}
    total_source = 0
    seen: set[str] = set()
    try:
        with zipfile.ZipFile(BytesIO(raw), "r") as archive:
            members = archive.infolist()
            if len(members) > MAX_ZIP_MEMBERS:
                raise ValueError("El ZIP contiene demasiadas entradas; excluye dependencias y archivos generados")
            counts["zip_entries"] = len(members)
            for member in members:
                if member.is_dir() and member.filename in {".", "./"}:
                    continue
                path = _safe_archive_path(member.filename)
                if member.is_dir():
                    continue
                unix_mode = member.external_attr >> 16
                if stat.S_ISLNK(unix_mode):
                    raise ValueError("El ZIP no puede incluir enlaces simbólicos")
                if member.flag_bits & 0x1:
                    raise ValueError("El ZIP no puede tener archivos cifrados")
                if not is_allowed(path):
                    counts["skipped_noncode"] += 1
                    continue
                if path.casefold() in seen:
                    raise ValueError("El ZIP contiene nombres de código repetidos")
                seen.add(path.casefold())
                if member.file_size > MAX_BYTES_PER_FILE:
                    counts["skipped_oversized"] += 1
                    continue
                if len(source_files) >= MAX_PROJECT_FILES:
                    raise ValueError("Más de 160 archivos de código válidos: crea un ZIP con src y módulos propios")
                if total_source + member.file_size > MAX_PROJECT_SOURCE_BYTES:
                    raise ValueError("Código fuente del ZIP supera 3 MB: excluye archivos grandes o genera un ZIP de src")
                # Límite real de lectura por entrada: no confiar solo en metadatos.
                with archive.open(member, "r") as stream:
                    payload = stream.read(MAX_BYTES_PER_FILE + 1)
                if len(payload) > MAX_BYTES_PER_FILE:
                    raise ValueError("Entrada ZIP excede el tamaño permitido")
                try:
                    content = payload.decode("utf-8")
                except UnicodeDecodeError:
                    counts["skipped_binary"] += 1
                    continue
                total_source += len(payload)
                source_files.append({"path":path, "content":content})
    except (zipfile.BadZipFile, EOFError, NotImplementedError) as exc:
        raise ValueError("ZIP dañado o formato de compresión no compatible") from exc
    except RuntimeError as exc:
        raise ValueError("No se puede leer un archivo del ZIP") from exc
    if not source_files:
        raise ValueError("No se encontraron archivos de código UTF-8 compatibles dentro del ZIP")
    counts["source_bytes"] = total_source
    return source_files, counts

def analyze_zip(raw: bytes) -> tuple[dict[str, Any], list[dict[str, str]]]:
    sources, counts = load_zip_sources(raw)
    findings = []
    chunk: list[dict[str, str]] = []
    chunk_bytes = 0
    limit_reached = False

    def flush() -> None:
        nonlocal chunk, chunk_bytes, limit_reached
        if not chunk:
            return
        batch = scan_sources(chunk)
        if len(findings) + len(batch["findings"]) > MAX_FINDINGS_RETURNED or len(batch["findings"]) >= 100:
            limit_reached = True
        findings.extend(batch["findings"][:max(0, MAX_FINDINGS_RETURNED - len(findings))])
        chunk, chunk_bytes = [], 0

    for file in sources:
        size = len(file["content"].encode("utf-8"))
        if chunk and (len(chunk) >= MAX_FILES or chunk_bytes + size > MAX_TOTAL):
            flush()
        chunk.append(file)
        chunk_bytes += size
    flush()
    scan: dict[str, Any] = {
        "source":"zip_static_rules", "files_scanned":len(sources),
        "files":[f["path"] for f in sources], "findings":findings,
        "project_map": build_project_map(sources, findings),
        "findings_total":len(findings), "findings_limited":limit_reached,
        "execution":"none", "incidents_created":0, "archive":counts,
        "note":(
            "Revisión estática real de archivos del ZIP, sin ejecutarlos. "
            "Las coincidencias requieren verificación; un resultado sin hallazgos no acredita seguridad."
            + (" Se alcanzó el límite de 150 coincidencias mostradas." if limit_reached else "")
        ),
    }
    return scan, sources

def _redact_excerpt(code: str) -> str:
    """Redacción de patrones comunes; NO garantiza eliminar todas las credenciales."""
    code = re.sub(
        r"""(?i)\b(password|passwd|secret(?:_key)?|api[_-]?key|access[_-]?token|private[_-]?key)\s*[:=]\s*(['"])[^\r\n]*?\2""",
        r"\1 = '[REDACTED]'",
        code,
    )
    code = re.sub(r"(?i)(bearer\s+)[A-Za-z0-9_.-]{12,}",r"\1[REDACTED]",code)
    return code

def review_zip_with_ai(scan: dict[str, Any], sources: list[dict[str, str]], enabled: bool) -> dict[str, Any]:
    """Usa Ollama en loopback para explicar una muestra; no usa API de pago."""
    from app.services.intelligence.local_code_explanation import review_sources_with_local_ai
    return review_sources_with_local_ai(scan, sources, enabled)
