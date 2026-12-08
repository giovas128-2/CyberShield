"""Mapa estructural PASIVO de los archivos aceptados por el lector CyberShield.

No ejecuta ni importa código analizado. Los símbolos de Python se extraen del
AST; los de JavaScript/TypeScript son indicios heurísticos, no un parser completo.
El resultado contiene solo metadatos, nunca líneas de código ni valores secretos.
"""
import ast
from collections import Counter
from pathlib import PurePosixPath
import re

LANGUAGE_BY_SUFFIX = {
    ".py": "Python", ".js": "JavaScript", ".jsx": "JavaScript/JSX",
    ".ts": "TypeScript", ".tsx": "TypeScript/TSX", ".php": "PHP",
    ".java": "Java", ".go": "Go", ".rb": "Ruby", ".sql": "SQL",
    ".yml": "YAML", ".yaml": "YAML", ".json": "JSON",
}
SYMBOL_LIMIT_PER_FILE = 12
NAME = r"([A-Za-z_$][A-Za-z0-9_$]*)"
JS_DECLARATION = re.compile(
    r"^\s*(?:(?:export|default|declare)\s+)*"
    r"(?:(?:async)\s+)?(?:function|class)\s+" + NAME + r"\b"
)
JS_ARROW = re.compile(
    r"^\s*(?:(?:export)\s+)?(?:const|let)\s+" + NAME
    + r"\s*=\s*(?:async\s+)?(?:\([^)]{0,120}\)|[A-Za-z_$][A-Za-z0-9_$]*)\s*=>"
)


def _symbols(path: str, content: str) -> tuple[list[dict], bool, str]:
    suffix = PurePosixPath(path).suffix.lower()
    found = []
    parser = "none"
    if suffix == ".py":
        parser = "python_ast"
        try:
            tree = ast.parse(content)
        except (SyntaxError, ValueError, RecursionError):
            return [], False, "python_syntax_not_parsed"
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                found.append({
                    "name": node.name[:80],
                    "kind": "class" if isinstance(node, ast.ClassDef) else "function",
                    "line": node.lineno,
                })
    elif suffix in {".js", ".jsx", ".ts", ".tsx"}:
        parser = "javascript_heuristic"
        for line_number, line in enumerate(content.splitlines(), 1):
            if len(line) > 500:
                continue
            declaration = JS_DECLARATION.match(line)
            arrow = None if declaration else JS_ARROW.match(line)
            if declaration or arrow:
                found.append({
                    "name": (declaration or arrow).group(1)[:80],
                    "kind": "class" if declaration and re.search(r"\bclass\b", line[:declaration.end()]) else "function",
                    "line": line_number,
                })
    found.sort(key=lambda item: item["line"])
    return found[:SYMBOL_LIMIT_PER_FILE], len(found) > SYMBOL_LIMIT_PER_FILE, parser


def build_project_map(sources: list[dict], findings: list[dict]) -> dict:
    """Resume solo fuentes previamente admitidas, con límites de visualización."""
    counts = Counter(
        str(f.get("file")) for f in findings if isinstance(f, dict)
    )
    languages = Counter()
    folders = Counter()
    indexed = []
    total_lines = 0
    for source in sources[:160]:
        path = str(source.get("path") or "")[:240]
        content = source.get("content")
        if not path or not isinstance(content, str):
            continue
        suffix = PurePosixPath(path).suffix.lower()
        language = LANGUAGE_BY_SUFFIX.get(suffix, "Otro")
        folder = path.rpartition("/")[0] or "(raíz)"
        lines = len(content.splitlines())
        total_lines += lines
        languages[language] += 1
        folders[folder] += 1
        symbols, limited, parser = _symbols(path, content)
        indexed.append({
            "path": path, "folder": folder, "language": language,
            "lines": lines, "symbols": symbols, "symbols_limited": limited,
            "symbol_extraction": parser,
            "findings_count": counts[path],
        })
    return {
        "files_indexed": len(indexed),
        "lines_indexed": total_lines,
        "languages": [
            {"name": name, "files": count}
            for name, count in languages.most_common()
        ],
        "folders": [
            {"path": name, "files": count}
            for name, count in folders.most_common(20)
        ],
        "files": indexed,
        "note": (
            "Mapa de los archivos admitidos, no del proyecto completo. "
            "Python: AST sin ejecución. JavaScript/TypeScript: símbolos heurísticos. "
            "No se analizan dependencias, flujo de datos ni ejecución real. "
            "Los conteos de hallazgos pueden estar limitados por el tamaño del informe."
        ),
    }
