"""Plantillas condicionales explicables; nunca ejecuta código externo."""
import ast


def conditional_python_example(path: str, rule: str, snippet: str,
                               input_format: str) -> dict | None:
    """Da un ejemplo SOLO para una función simple de retorno eval(variable)."""
    if not path.lower().endswith(".py") or rule != "CS-CODE-01":
        return None
    if input_format not in ("python_literals", "json"):
        return None
    try:
        parsed = ast.parse(snippet)
    except (SyntaxError, ValueError, RecursionError):
        return None
    for node in parsed.body:
        if not isinstance(node, ast.FunctionDef):
            continue
        args = node.args
        if (node.decorator_list or args.posonlyargs or args.kwonlyargs
                or args.vararg or args.kwarg or args.defaults
                or args.kw_defaults or len(args.args) != 1
                or len(node.body) != 1):
            continue
        statement = node.body[0]
        if not isinstance(statement, ast.Return):
            continue
        call = statement.value
        if (not isinstance(call, ast.Call)
                or not isinstance(call.func, ast.Name)
                or call.func.id != "eval" or len(call.args) != 1
                or call.keywords):
            continue
        parameter = args.args[0].arg
        if not isinstance(call.args[0], ast.Name) or call.args[0].id != parameter:
            continue
        library, method = (
            ("ast", "literal_eval") if input_format == "python_literals"
            else ("json", "loads")
        )
        condition = (
            "Ejemplo aplicable SOLO si la entrada consiste en literales Python "
            "(números, cadenas, listas o diccionarios). No ejecuta cálculos."
            if input_format == "python_literals"
            else "Ejemplo aplicable SOLO si la entrada es JSON válido. No admite "
                 "expresiones arbitrarias ni toda la sintaxis de Python."
        )
        code = (
            f"import {library}\n\n"
            f"def {node.name}({parameter}: str):\n"
            f"    return {library}.{method}({parameter})"
        )
        return {"code": code, "condition": condition}
    return None


def conditional_php_example(path: str, rule: str, snippet: str) -> dict | None:
    """Ejemplos PHP orientativos; nunca son parches completos ni aplicados.

    No se infieren esquemas, conexiones, contraseñas ni dependencias. Los
    fragmentos para PHP se muestran incluso cuando Ollama no puede justificarlos.
    """
    if not path.lower().endswith(".php"):
        return None
    if (rule == "CS-CODE-08" and "hash_equals" in snippet
            and "$guardada" in snippet and "$contrasena" in snippet
            and "permitir_password_texto" in snippet):
        return {
            "code": "$coincide = password_verify($contrasena, $guardada);",
            "condition": (
                "Ejemplo SOLO después de migrar TODAS las contraseñas heredadas "
                "a hashes creados con password_hash(). Si permitir_password_texto "
                "ya es false, el acceso en texto plano está deshabilitado en esa "
                "configuración y el cambio sería limpieza preventiva. "
                "Hay que adaptar la lógica completa y probar cuentas antiguas."
            ),
        }
    if (rule == "CS-CODE-07" and "/config" in path.lower()
            and "[POSIBLE DATO SENSIBLE OCULTO]" in snippet):
        return {
            "code": (
                "$dbPassword = getenv('DB_PASSWORD');\n"
                "if ($dbPassword === false || $dbPassword === '') {\n"
                "    throw new RuntimeException('Falta DB_PASSWORD en el servidor');\n"
                "}\n"
                "// Incorporar $dbPassword en el arreglo de conexion PDO."
            ),
            "condition": (
                "Referencia ilustrativa, NO reemplazo directo del archivo. "
                "Solo si el valor detectado es una contraseña REAL, configura "
                "DB_PASSWORD fuera del ZIP, verifica la variable en el arranque "
                "y adapta el nombre del campo. Si es un marcador de ejemplo, "
                "no se necesita sustituirlo. Rota secretos realmente expuestos."
            ),
        }
    return None
