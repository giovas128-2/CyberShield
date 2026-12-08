"""Comprobación pasiva de sintaxis para propuestas de código, sin ejecución."""
import ast


def check_proposal_syntax(path: str, code: str | None) -> dict:
    """Solo ast.parse en Python; no importa, compila ni ejecuta el proyecto."""
    if not code:
        return {
            "status": "no_code", "method": "none", "executed": False,
            "message": "No se recibió una propuesta de código para comprobar.",
        }
    if not isinstance(path, str) or not path.lower().endswith(".py"):
        return {
            "status": "unsupported", "method": "none", "executed": False,
            "message": "La validación de sintaxis aún solo admite fragmentos Python.",
        }
    if "[POSIBLE DATO SENSIBLE OCULTO]" in code:
        return {
            "status": "redacted", "method": "none", "executed": False,
            "message": "La propuesta contiene líneas ocultas: no se puede comprobar su sintaxis completa.",
        }
    if not isinstance(code, str) or len(code) > 3500:
        return {
            "status": "unsupported", "method": "none", "executed": False,
            "message": "El fragmento no cumple el límite para analizar su sintaxis.",
        }
    try:
        ast.parse(code)
    except (SyntaxError, ValueError, RecursionError, MemoryError) as exc:
        # No devolvemos líneas ni detalles potencialmente sensibles del código.
        line = getattr(exc, "lineno", None)
        return {
            "status": "syntax_issue", "method": "python_ast", "executed": False,
            "line": line if isinstance(line, int) and 1 <= line <= 100000 else None,
            "message": (
                "El fragmento no supera el análisis sintáctico de Python. "
                "Puede estar incompleto o contener un error; no se ha ejecutado."
            ),
        }
    return {
        "status": "parsed", "method": "python_ast", "executed": False,
        "message": (
            "Python pudo interpretar la estructura sintáctica del fragmento con AST, "
            "sin ejecutarlo. NO demuestra que funcione, sea seguro ni compatible con el proyecto."
        ),
    }
