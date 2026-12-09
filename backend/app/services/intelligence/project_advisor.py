"""Recomendaciones contextuales de seguridad: código revisado + perfil declarado.

Sin LLM, red, ejecución de código, escrituras de base de datos ni cambios
de protección. Distingue indicios por reglas de necesidades que declara el usuario.
"""
from collections import Counter
from pathlib import PurePosixPath
import re

RULES = {
    "CS-CODE-01": ("Evitar evaluación dinámica de código", "critical", "CWE-95",
        "Se detectó un patrón compatible con evaluación dinámica; validar si el contenido es controlado.",
        "Sustituir evaluación de cadenas por parsers o funciones de una lista permitida.",
        "Revisar el archivo y confirmar que ninguna entrada externa llega a una evaluación dinámica."),
    "CS-CODE-02": ("Reducir exposición a ejecución de comandos", "high", "CWE-78",
        "Se detectó un patrón que podría construir comandos desde datos no confiables.",
        "Usar APIs seguras, evitar shell y validar los argumentos en el servidor.",
        "Inspeccionar flujo de entradas y realizar pruebas autorizadas de validación."),
    "CS-CODE-03": ("Parametrizar consultas a base de datos", "high", "CWE-89",
        "Existe una coincidencia con construcción dinámica de consultas; no confirma inyección.",
        "Usar consultas parametrizadas y permisos mínimos para la cuenta de base de datos.",
        "Revisar la consulta marcada y comprobar que las entradas no alteren su estructura SQL."),
    "CS-CODE-04": ("Mantener la validación TLS", "medium", "CWE-295",
        "Se detectó un ajuste que podría desactivar la verificación de certificados.",
        "Mantener verificación TLS y certificados confiables, sin saltarse errores.",
        "Verificar configuración de clientes HTTPS en entornos de prueba y producción."),
    "CS-CODE-05": ("Desactivar depuración en producción", "high", "CWE-489",
        "Se encontró una configuración compatible con modo de depuración.",
        "Separar configuraciones de desarrollo y producción y ocultar errores internos.",
        "Comprobar que el modo de depuración esté deshabilitado en el despliegue real."),
    "CS-CODE-06": ("Gestionar y rotar posibles secretos", "high", "CWE-798",
        "Se detectó un patrón parecido a un secreto incrustado; requiere comprobación manual.",
        "Mover secretos a un gestor seguro y rotar credenciales realmente expuestas.",
        "Confirmar si el valor es una credencial real sin mostrarla ni copiarla al informe."),
    "CS-CODE-07": ("Revisar credenciales incluidas en la configuración PHP", "high", "CWE-798",
        "Hay un posible valor sensible embebido en archivos PHP del proyecto; requiere comprobar si es una credencial real.",
        "Excluir archivos de configuración privados de ZIPs y repositorios publicados; usar variables de entorno y renovar credenciales expuestas.",
        "Revisar la distribución final sin mostrar los valores; comprobar que el archivo se sirva con acceso denegado."),
    "CS-CODE-08": ("Retirar compatibilidad con contraseñas en texto plano", "high", "CWE-256",
        "Se encontró código compatible con comparación heredada de contraseñas sin hash; verificar si la opción está activada.",
        "Migrar credenciales heredadas a password_hash y verificar únicamente con password_verify.",
        "Probar migración de cuentas de laboratorio y confirmar que la autenticación ya no acepte contraseñas almacenadas en texto claro."),
    "CS-CODE-09": ("Revisar deserialización insegura", "high", "CWE-502",
        "Se encontró una llamada de deserialización que exige verificar el origen de los datos.",
        "No usar pickle ni carga YAML insegura para entradas no confiables; utilizar formatos seguros con validación.",
        "Seguir la procedencia del dato y probar la validación sin ejecutar contenido ajeno."),
    "CS-CODE-10": ("Actualizar algoritmos de hash cuando protejan seguridad", "medium", "CWE-327",
        "Se encontró MD5 o SHA-1; podría ser aceptable para una suma de comprobación no sensible.",
        "Usar criptografía vigente para protección de integridad y hashes adaptativos para contraseñas.",
        "Revisar el propósito del hash y comprobar que no se use para contraseñas o firmas."),
}
LANGUAGES = {
    ".py": "Python", ".php": "PHP", ".ts": "TypeScript", ".tsx": "TypeScript/TSX",
    ".js": "JavaScript", ".jsx": "JavaScript/JSX", ".java": "Java",
    ".go": "Go", ".rb": "Ruby", ".sql": "SQL",
}
PRIORITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

# Las recomendaciones contextuales NO son hallazgos detectados.
PROFILE_RULES = (
    ("internet_exposed", "Revisar protección de la superficie pública",
     "high", "La persona indicó que la aplicación está disponible desde internet.",
     "Verificar HTTPS, configuración del servidor, exposición de servicios y límites de solicitudes.",
     "Comprobar con autorización los servicios realmente publicados y sus configuraciones."),
    ("uses_authentication", "Revisar autenticación, sesiones y autorización",
     "high", "La persona indicó que hay cuentas o inicio de sesión.",
     "Aplicar control de acceso del lado servidor, gestión segura de sesiones y límites de intentos.",
     "Probar con cuentas de distintos roles que los recursos ajenos no puedan consultarse."),
    ("handles_sensitive_data", "Proteger información sensible declarada",
     "high", "La persona indicó que se manejan datos sensibles.",
     "Minimizar datos, revisar permisos de acceso, cifrado y manejo de secretos.",
     "Inventariar datos y accesos autorizados; verificar configuraciones reales."),
)


def project_advice(scan: dict, files: list[str], context: dict | None = None) -> dict:
    """Genera propuestas legibles sin convertir coincidencias en vulnerabilidades confirmadas."""
    context = context or {}
    safe_paths = [str(path)[:240] for path in files[:160] if isinstance(path, str)]
    by_language = Counter()
    language_evidence: dict[str, list[str]] = {}
    for path in safe_paths:
        suffix = PurePosixPath(path.replace("\\", "/")).suffix.lower()
        language = LANGUAGES.get(suffix)
        if language:
            by_language[language] += 1
            language_evidence.setdefault(language, [])
            if len(language_evidence[language]) < 2:
                language_evidence[language].append(path)

    recommendations = []
    findings = scan.get("findings", [])
    for rule, (title, priority, cwe, reason, action, verify) in RULES.items():
        matched = [f for f in findings if isinstance(f, dict) and f.get("rule") == rule]
        if not matched:
            continue
        examples = [{
            "file": str(f.get("file", ""))[:240],
            "line": int(f.get("line", 0)) if isinstance(f.get("line"), int) else 0,
            "rule": rule,
        } for f in matched[:3]]
        number = cwe.partition("-")[-1]
        if rule == "CS-CODE-07" and all(
            entry.get("risk_evidence") == "placeholder_example" for entry in matched
        ):
            priority = "low"
            title = "Comprobar marcadores de configuración"
            reason = (
                "Los valores parecen marcadores de ejemplo, no credenciales reales. "
                "Se debe confirmar en el entorno antes de informar exposición."
            )
            action = (
                "Mantener valores verdaderos fuera del repositorio y del ZIP. "
                "Si son únicamente marcadores, no requiere rotar secretos inexistentes."
            )
        if rule == "CS-CODE-03" and all(
            item.get("risk_evidence") == "dynamic_fragment_origin_unknown"
            for item in matched
        ):
            priority = "medium"
            title = "Comprobar origen de filtros SQL dinámicos"
            reason = (
                "Se observan fragmentos de SQL construidos dinámicamente, pero "
                "no se ha demostrado que provengan de entradas inseguras. "
                "Las consultas preparadas y las listas permitidas pueden ser adecuadas."
            )
            action = (
                "Rastrear $where y demás variables hasta su construcción. "
                "Conservar consultas preparadas y listas de fragmentos constantes "
                "si están correctamente implementadas; parametrizar valores externos."
            )
        recommendations.append({
            "id": f"code:{rule}",
            "title": title, "priority": priority,
            "reason": reason, "suggested_action": action,
            "verification_plan": verify, "origin": "code_pattern",
            "evidence_status": "requires_human_verification",
            "evidence": examples, "matches": len(matched),
            "reference_url": f"https://cwe.mitre.org/data/definitions/{number}.html",
            "protection_installed": False,
        })

    for key, title, priority, reason, action, verify in PROFILE_RULES:
        if context.get(key) is True:
            recommendations.append({
                "id": f"profile:{key}", "title": title, "priority": priority,
                "reason": reason, "suggested_action": action,
                "verification_plan": verify, "origin": "user_declared",
                "evidence_status": "not_verified_in_code",
                "evidence": [], "matches": 0, "reference_url": None,
                "protection_installed": False,
            })

    if context.get("project_type") == "api":
        recommendations.append({
            "id": "profile:api", "title": "Evaluar controles propios de API",
            "priority": "medium",
            "reason": "La persona describió el proyecto como una API.",
            "suggested_action": "Revisar validación de entradas, autenticación por endpoint, autorización y límites de consumo.",
            "verification_plan": "Inventariar rutas y comprobar controles existentes con pruebas autorizadas.",
            "origin": "user_declared", "evidence_status": "not_verified_in_code",
            "evidence": [], "matches": 0, "reference_url": None,
            "protection_installed": False,
        })

    recommendations.sort(key=lambda rec: (
        PRIORITY_ORDER.get(rec["priority"], 9),
        0 if rec["origin"] == "code_pattern" else 1,
        rec["id"],
    ))
    return {
        "project": {
            "name": str(context.get("name") or "").strip()[:100],
            "description": str(context.get("description") or "").strip()[:1500],
            "project_type": str(context.get("project_type") or "unspecified"),
            "declared_characteristics": [
                key for key in ("internet_exposed", "uses_authentication", "handles_sensitive_data")
                if context.get(key) is True
            ],
            "languages_observed": [
                {"name": name, "files": count, "examples": language_evidence.get(name, [])}
                for name, count in by_language.most_common()
            ],
            "description_origin": "user_declared",
            "technology_origin": "file_extensions_only",
        },
        "recommendations": recommendations[:12],
        "recommendations_total": len(recommendations),
        "source_files_reviewed": int(scan.get("files_scanned", len(safe_paths))),
        "status": "preliminary_contextual_review",
        "automatic_application": False,
        "protection_installed": False,
        "note": (
            "El perfil es declarado por la persona y los lenguajes se infieren solo "
            "de extensiones de archivos. Las coincidencias por reglas son indicios, "
            "no vulnerabilidades demostradas. Las medidas sugeridas por el perfil "
            "no son hallazgos técnicos. El análisis es parcial y no garantiza seguridad."
        ),
    }
