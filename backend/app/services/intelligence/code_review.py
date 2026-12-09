"""Análisis defensivo de código fuente: reglas locales y explicación opcional con LLM.

No ejecuta el código, no usa shell, no clona repositorios y no crea incidentes.
Las coincidencias requieren revisión; no son CVE confirmados.
"""
import os
import re
from typing import Any

import httpx

from app.services.intelligence.project_structure import build_project_map

MAX_FILES = 20
MAX_BYTES_PER_FILE = 60_000
MAX_TOTAL = 180_000
ALLOWED_EXTENSIONS = (".py", ".js", ".jsx", ".ts", ".tsx", ".php", ".java", ".go", ".rb", ".yml", ".yaml", ".json", ".env.example", ".sql")
IGNORED_PARTS = {"node_modules", "vendor", "dist", "build", ".git", "venv", ".venv", "coverage", "tests", "__tests__"}
PATTERNS = (
    ("CS-CODE-01", "critical", "Posible ejecución de código dinámico",
     r"(?<![\w.$>:])(?:eval|exec)\s*\(|\bnew\s+Function\s*\(", "CWE-95",
     "Distingue eval/exec directos de métodos de bibliotecas. Para cadenas externas utiliza parsers y operaciones permitidas."),
    ("CS-CODE-02", "high", "Comando del sistema con shell habilitada",
     r"\bshell\s*=\s*True\b|\b(?:exec|system)\s*\(\s*\$_(?:GET|POST|REQUEST)", "CWE-78",
     "Evita ejecutar órdenes construidas con datos externos y usa APIs seguras."),
    ("CS-CODE-03", "high", "Posible consulta SQL por concatenación",
     r"\b(?:SELECT\b[^\r\n]{0,200}?\bFROM\b|INSERT\s+INTO\b|UPDATE\s+[A-Za-z_]\w*\s+SET\b|DELETE\s+FROM\b)", "CWE-89",
     "Una consulta estática o parametrizada no implica inyección. Si se incorporan entradas externas al SQL, usa parámetros preparados."),
    ("CS-CODE-04", "medium", "Verificación TLS deshabilitada",
     r"verify\s*=\s*False\b|rejectUnauthorized\s*:\s*false", "CWE-295",
     "Mantén la validación de certificados TLS habilitada."),
    ("CS-CODE-05", "high", "Modo de depuración habilitado",
     r"\bDEBUG\s*=\s*True\b|\bdebug\s*=\s*True\b|app\.run\(.{0,100}debug\s*=\s*True", "CWE-489",
     "Desactiva la depuración en despliegues y evita filtrar información sensible."),
    ("CS-CODE-06", "high", "Posible secreto incrustado",
     r"\b(?:password|secret_key|api_key|access_token)\s*[:=]\s*['\"][^'\"]{8,}['\"]", "CWE-798",
     "Usa un gestor de secretos o variables de entorno; rota las credenciales expuestas."),
    ("CS-CODE-07", "high", "Posible credencial de configuración PHP",
     r"""['"](?:password|stripe_secret|stripe_webhook_secret|client_secret|api_key)['"]\s*=>\s*['"][^'"]{8,}['"]""", "CWE-798",
     "Evita incluir credenciales en ZIPs distribuidos; usa configuración externa y verifica si requieren rotación."),
    ("CS-CODE-08", "high", "Compatibilidad heredada con contraseña en texto plano",
     r"""['"]permitir_password_texto['"]\s*=>\s*true\b|hash_equals\s*\(\s*\$guardada\s*,\s*\$contrasena""", "CWE-256",
     "Migra cuentas antiguas a hashes con password_hash/password_verify y desactiva la comparación en texto claro."),
    ("CS-CODE-09", "high", "Deserialización potencialmente insegura",
     r"\bpickle\.(?:load|loads)\s*\(|\byaml\.unsafe_load\s*\(", "CWE-502",
     "No deserialices datos de origen no confiable con pickle o unsafe_load. Usa formatos validados."),
    ("CS-CODE-10", "medium", "Algoritmo de hash heredado",
     r"\bhashlib\.(?:md5|sha1)\s*\(|\bcreateHash\s*\(\s*['\"](?:md5|sha1)['\"]", "CWE-327",
     "Comprueba el uso: MD5/SHA-1 no son adecuados para firmas ni contraseñas. Para contraseñas usa hashes adaptativos."),
)

_SQL_STATEMENT = re.compile(
    r"\b(?:SELECT\b.{0,150}?\bFROM\b|INSERT\s+INTO\b|"
    r"UPDATE\s+[A-Za-z_]\w*\s+SET\b|DELETE\s+FROM\b)", re.IGNORECASE
)
_SQL_INTERPOLATION = re.compile(
    r"\$\{[^}\r\n]{1,70}\}|\{\$[A-Za-z_]\w*\}|\$[A-Za-z_]\w*"
    r"|\{[A-Za-z_][\w.]{0,40}\}"
)


def _quoted_segments(line: str):
    """Recupera literales pequeños de una línea sin evaluar la sintaxis ajena."""
    i = 0
    while i < len(line):
        if line[i] not in ("'", '"', "\x60"):
            i += 1
            continue
        quote = line[i]
        start = i
        i += 1
        content = []
        while i < len(line):
            if line[i] == "\\" and i + 1 < len(line):
                content.extend((line[i], line[i + 1]))
                i += 2
            elif line[i] == quote:
                yield start, i, "".join(content), quote
                i += 1
                break
            else:
                content.append(line[i])
                i += 1


def _possible_dynamic_sql(line: str) -> bool:
    """Heurística conservadora: solo si hay SQL dentro de una cadena y
    señales de concatenación/interpolación. No equivale a análisis de flujo.
    Evita confundir el '+' de UPDATE stock=stock+? o variables posteriores
    a PDO->execute() con una consulta SQL construida dinámicamente.
    """
    for start, end, literal, quote in _quoted_segments(line):
        if not _SQL_STATEMENT.search(literal):
            continue
        if quote != "'" and _SQL_INTERPOLATION.search(literal):
            return True
        if start > 0 and line[start - 1] in ("f", "F") and re.search(r"\{[^}]+\}", literal):
            return True
        if re.match(r"\s*[+.]\s*(?:\$[A-Za-z_]|\w|\()", line[end + 1:]):
            return True
        if re.search(r"[+.]\s*$", line[:start]):
            return True
    return False


def _is_obvious_config_placeholder(line: str) -> bool:
    """Marca solo identificadores de ejemplo dentro del VALOR (sin filtrarlo)."""
    match = re.search(
        r"""['"](?:password|stripe_secret|stripe_webhook_secret|client_secret|api_key)['"]\s*=>\s*['"]([^'"]{1,120})['"]""",
        line, re.IGNORECASE
    )
    return bool(match and re.match(
        r"(?i)^(?:CAMBIA|REEMPLAZA|TU_|YOUR_|PLACEHOLDER|EXAMPLE|CHANGE[_-]?ME)",
        match.group(1)
    ))


def _sql_evidence_class(line: str) -> str:
    """Distingue interpolación de entrada directa de SQL dinámico no trazado.

    No verifica el flujo de datos. No clasificar automáticamente como inyección
    un filtro armado con constantes/allowlist y ejecutado por PDO::prepare.
    """
    direct_request = re.search(r"\$_(?:GET|POST|REQUEST|COOKIE)\b", line)
    if direct_request:
        return "direct_request_needs_verification"
    return "dynamic_fragment_origin_unknown"


def is_allowed(path: str) -> bool:
    if not isinstance(path, str) or not path or len(path) > 240 or "\x00" in path:
        return False
    normalized = path.replace("\\", "/")
    parts = normalized.split("/")
    if normalized.startswith("/") or re.match(r"^[A-Za-z]:", normalized):
        return False
    if any(part in ("", ".", "..") or part.lower() in IGNORED_PARTS for part in parts):
        return False
    return normalized.lower().endswith(ALLOWED_EXTENSIONS)

def scan_sources(files: list[dict[str, str]]) -> dict[str, Any]:
    if not files or len(files) > MAX_FILES:
        raise ValueError("Se requieren entre 1 y 20 archivos de código")
    total = 0
    valid_sources: list[dict[str, str]] = []
    # Validar el lote completo antes de aplicar el límite de coincidencias.
    for item in files:
        if not isinstance(item, dict):
            raise ValueError("Ruta o archivo no permitido")
        path, content = item.get("path"), item.get("content")
        if not isinstance(path, str) or not isinstance(content, str) or not is_allowed(path):
            raise ValueError("Ruta o archivo no permitido")
        size = len(content.encode("utf-8"))
        total += size
        if size > MAX_BYTES_PER_FILE or total > MAX_TOTAL:
            raise ValueError("Archivos demasiado grandes para una revisión segura")
        valid_sources.append({"path": path, "content": content})

    findings: list[dict[str, Any]] = []
    inspected: list[str] = []
    reviewed_sources: list[dict[str, str]] = []
    limited = False
    for item in valid_sources:
        path, content = item["path"], item["content"]
        inspected.append(path)
        reviewed_sources.append(item)
        for number, line in enumerate(content.splitlines(), 1):
            if len(line) > 3000:
                continue
            for rule_id, severity, title, pattern, cwe, recommendation in PATTERNS:
                if re.search(pattern, line, re.IGNORECASE):
                    if rule_id == "CS-CODE-03" and not _possible_dynamic_sql(line):
                        continue
                    sql_kind = _sql_evidence_class(line) if rule_id == "CS-CODE-03" else None
                    placeholder = rule_id == "CS-CODE-07" and _is_obvious_config_placeholder(line)
                    findings.append({
                        "id": f"{path}:{number}:{rule_id}",
                        "file": path, "line": number,
                        "rule": rule_id,
                        "severity": ("low" if placeholder else
                                     "high" if sql_kind == "direct_request_needs_verification"
                                     else "medium" if sql_kind else severity),
                        "title": ("Marcador de configuración de ejemplo: verificar"
                                  if placeholder else
                                  "Consulta SQL dinámica: comprobar origen de fragmentos"
                                  if sql_kind == "dynamic_fragment_origin_unknown" else title),
                        "cwe": cwe,
                        "recommendation": recommendation,
                        "evidence": (
                            "El valor parece un marcador explícito de ejemplo; no confirma una credencial real."
                            if placeholder else
                            "SQL dinámico detectado, pero el fragmento no prueba entrada no confiable. "
                            "Verifica el origen de variables, listas permitidas y parámetros preparados."
                            if sql_kind == "dynamic_fragment_origin_unknown" else
                            "La consulta parece incluir una entrada HTTP directa. "
                            "Comprueba los datos y verifica el flujo antes de afirmar una inyección."
                            if sql_kind else
                            "Coincidencia de patrón; revisar el contexto y los datos de entrada"
                        ),
                        "risk_evidence": "placeholder_example" if placeholder else sql_kind,
                        "verification": "unverified",
                    })
                    if len(findings) >= 100:
                        limited = True
                        break
            if limited:
                break
        if limited:
            break
    return {
        "source": "static_rules",
        "files_scanned": len(inspected), "files": inspected,
        "findings": findings, "findings_total": len(findings),
        "findings_limited": limited,
        "project_map": build_project_map(reviewed_sources, findings),
        "execution": "none", "incidents_created": 0,
        "note": "Resultados preliminares: las coincidencias no demuestran explotación."
                + (" Se alcanzó el límite de 100 hallazgos y el escaneo puede ser parcial." if limited else ""),
    }

def github_public_files(owner: str, repo: str, branch: str = "") -> list[dict[str, str]]:
    """Lectura acotada de repos públicos; no se admiten URLs arbitrarias ni tokens."""
    slug = re.compile(r"[A-Za-z0-9_.-]{1,100}\Z")
    if not slug.fullmatch(owner) or not slug.fullmatch(repo) or (branch and not re.fullmatch(r"[A-Za-z0-9_./-]{1,100}", branch)):
        raise ValueError("Repositorio o rama inválidos")
    base = f"https://api.github.com/repos/{owner}/{repo}"
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "CyberShield-CodeReview"}
    with httpx.Client(timeout=12, follow_redirects=False, headers=headers) as client:
        if not branch:
            info = client.get(base)
            info.raise_for_status()
            metadata = info.json()
            if metadata.get("private") is not False:
                raise ValueError("Solo se aceptan repositorios públicos")
            branch = metadata["default_branch"]
        tree = client.get(f"{base}/git/trees/{branch}", params={"recursive": "1"})
        tree.raise_for_status()
        data = tree.json()
        if data.get("truncated"):
            raise ValueError("Repositorio demasiado grande para una revisión completa")
        entries = [x for x in data.get("tree", []) if x.get("type") == "blob" and is_allowed(x.get("path", "")) and x.get("size", MAX_BYTES_PER_FILE+1) <= MAX_BYTES_PER_FILE]
        if len(entries) > MAX_FILES:
            raise ValueError(f"Repositorio con demasiados archivos elegibles ({len(entries)}); máximo {MAX_FILES}")
        files = []
        for entry in entries:
            blob = client.get(entry["url"])
            blob.raise_for_status()
            value = blob.json()
            if value.get("encoding") != "base64":
                continue
            import base64
            raw = base64.b64decode(value["content"])
            try:
                source = raw.decode("utf-8")
            except UnicodeDecodeError:
                continue
            files.append({"path": entry["path"], "content": source})
        return files

def explain_with_llm(scan: dict[str, Any], enabled: bool, sources: list[dict[str, str]] | None = None) -> dict[str, Any]:
    """Explica una muestra por Ollama local; no utiliza servicios externos."""
    from app.services.intelligence.local_code_explanation import review_sources_with_local_ai
    return review_sources_with_local_ai(scan, sources or [], enabled)
