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
