"""Resumen de contexto estático de proyectos: metadatos, nunca código completo."""
import ast
import json
from pathlib import PurePosixPath
import re

from app.services.intelligence.code_review import is_allowed

NAME = re.compile(r"^[A-Za-z0-9_@$./+-]{1,90}$")
JS_IMPORT = re.compile(
    r"""^\s*(?:(?:import|export)\b[^\r\n]{0,170}?\bfrom\s*"""
    r"""|import\s*[(]\s*|require\s*[(]\s*|import\s+)['"]([^'"]{1,90})['"]"""
)
TECH = {
    "react": "React", "react-native": "React Native",
    "expo": "Expo", "firebase": "Firebase", "express": "Express",
    "next": "Next.js", "typescript": "TypeScript", "vite": "Vite",
    "fastapi": "FastAPI", "flask": "Flask", "django": "Django",
    "sqlalchemy": "SQLAlchemy", "vue": "Vue",
}


def safe_names(names: list[str], limit: int = 12) -> list[str]:
    output = []
    for name in names:
        if isinstance(name, str) and NAME.fullmatch(name) and name not in output:
            output.append(name)
            if len(output) >= limit:
                break
    return output


def file_imports(path: str, content: str) -> list[str]:
    suffix = PurePosixPath(path).suffix.lower()
    names: list[str] = []
    if suffix == ".py":
        try:
            tree = ast.parse(content)
        except (SyntaxError, ValueError, RecursionError):
            return []
        for item in ast.walk(tree):
            if isinstance(item, ast.Import):
                names.extend(alias.name for alias in item.names)
            elif isinstance(item, ast.ImportFrom) and item.module:
                names.append(item.module)
    elif suffix in (".js", ".jsx", ".ts", ".tsx"):
        for line in content.splitlines()[:500]:
            if len(line) > 500:
                continue
            match = JS_IMPORT.match(line)
            if match:
                names.append(match.group(1))
    elif suffix in (".php", ".java", ".rb", ".go"):
        # Importación heurística: detecta solo identificadores literales;
        # no carga archivos ni evalúa includes, requires o valores externos.
        for line in content.splitlines()[:500]:
            if len(line) > 500 or line.lstrip().startswith(("//", "#", "*")):
                continue
            literal = None
            if suffix == ".php":
                match = re.match(r"^\s*use\s+([A-Za-z_\\][A-Za-z_0-9\\]*)\s*;", line)
                if match:
                    literal = match.group(1).replace("\\", ".")
                else:
                    match = re.match(
                        r"""^\s*(?:include|include_once|require|require_once)\s*\(?\s*['"]([^'"]{1,90})['"]""",
                        line
                    )
                    if match:
                        literal = match.group(1)
            elif suffix == ".java":
                match = re.match(
                    r"^\s*import\s+(?:static\s+)?([A-Za-z_][A-Za-z_0-9.]*)\s*;", line
                )
                if match:
                    literal = match.group(1)
            elif suffix == ".rb":
                match = re.match(r"""^\s*require(?:_relative)?\s*['"]([^'"]{1,90})['"]""", line)
                if match:
                    literal = match.group(1)
            else:
                match = re.match(r'^\s*(?:import\s+)?["]([A-Za-z0-9_./+-]{1,90})["]', line)
                if match:
                    literal = match.group(1)
            if literal:
                names.append(literal)
    return safe_names(names)


def package_names(sources: list[dict]) -> list[str]:
    names: list[str] = []
    for entry in sources[:160]:
        path = entry.get("path")
        content = entry.get("content")
        if not isinstance(path, str) or path.rsplit("/", 1)[-1] != "package.json":
            continue
        if not isinstance(content, str):
            continue
        try:
            package = json.loads(content)
        except (TypeError, ValueError, RecursionError):
            continue
        if not isinstance(package, dict):
            continue
        # No se envían versiones, scripts, URLs, variables, tokens ni valores.
        for key in ("dependencies", "devDependencies"):
            dependencies = package.get(key)
            if isinstance(dependencies, dict):
                names.extend(dependencies.keys())
    return safe_names(names, 24)


def build_project_context(sources: list[dict], project_map: dict | None = None) -> dict:
    """Pistas de imports, símbolos y dependencias; no verifica llamadas ni instalación."""
    accepted = [
        item for item in sources[:160]
        if isinstance(item, dict) and is_allowed(item.get("path"))
        and isinstance(item.get("content"), str)
    ]
    paths = [item["path"] for item in accepted]
    metadata = {
        item["path"]: item
        for item in (project_map or {}).get("files", [])
        if isinstance(item, dict) and isinstance(item.get("path"), str)
    }
    files = []
    imported = []
    for item in accepted:
        path, code = item["path"], item["content"]
        imports = file_imports(path, code)
        imported.extend(imports)
        symbols = safe_names([
            symbol.get("name")
            for symbol in metadata.get(path, {}).get("symbols", [])
            if isinstance(symbol, dict)
        ], 8)
        folder = path.rpartition("/")[0]
        nearby = [other for other in paths
                  if other != path and other.rpartition("/")[0] == folder][:4]
        files.append({
            "path": path, "imports": imports,
            "functions_or_classes": symbols, "nearby_files": nearby,
        })
    dependencies = package_names(accepted)
    technologies = []
    for item in imported + dependencies:
        name = item.lstrip("@").split("/", 1)[0].split(".", 1)[0].lower()
        if name in TECH and TECH[name] not in technologies:
            technologies.append(TECH[name])
            if len(technologies) >= 8:
                break
    return {
        "technologies": technologies, "dependencies": dependencies,
        "files": files,
        "note": (
            "Contexto estático y parcial de los archivos admitidos: imports "
            "(heurísticos en PHP/Java/Ruby/Go), "
            "símbolos y nombres de dependencias declaradas en package.json. "
            "Los archivos cercanos solo comparten carpeta. No se conocen llamadas "
            "reales, versiones instaladas ni flujos de datos; no se envían "
            "cuerpos de funciones adicionales al modelo."
        ),
    }
