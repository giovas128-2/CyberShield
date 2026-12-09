"""Patrones de seguridad por lenguaje: ejemplos orientativos, NO parches."""
from pathlib import PurePosixPath

LANG = {
    ".py":"Python", ".php":"PHP", ".js":"JavaScript", ".jsx":"React",
    ".ts":"TypeScript", ".tsx":"React", ".java":"Java", ".rb":"Ruby",
    ".go":"Go",
}
SQL = {
 "PHP": ("""function listarPedidos(PDO $db, ?string $estado): array {
    $filtros = ['1=1']; $valores = [];
    if ($estado !== null && $estado !== '') {
        $filtros[] = 'p.estado = ?'; // Solo condiciones SQL fijas
        $valores[] = $estado;
    }
    $sql = 'SELECT p.id FROM pedidos p WHERE ' . implode(' AND ', $filtros);
    $q = $db->prepare($sql);
    $q->execute($valores);
    return $q->fetchAll(PDO::FETCH_ASSOC);
}""","Ejemplo PDO de lista fija + valores parametrizados. Si ya haces esto en $where/$logWhere y prepare/execute, NO reemplaces la consulta sin demostrar un fallo."),
 "Python": ("""# Referencia sqlite3 (otros drivers cambian los marcadores)
cursor.execute("SELECT id FROM pedidos WHERE estado = ?", (estado,))
rows = cursor.fetchall()""","Solo para DB-API/sqlite3; adapta marcadores a PostgreSQL/MySQL y verifica el origen de columnas y fragmentos."),
 "JavaScript": ("""// Solo backend Node.js con driver pg/PostgreSQL.
const rows = await client.query(
  "SELECT id FROM pedidos WHERE estado = $1", [estado]
);""","No ejecutable en navegador. Requiere conexión y paquete pg; usa marcadores propios del driver."),
 "TypeScript": ("""// Solo backend TypeScript con driver pg.
const rows = await client.query(
  "SELECT id FROM pedidos WHERE estado = $1", [estado]
);""","No ejecutable en React cliente. Requiere client y driver pg; adapta a tu base de datos."),
 "Java": ("""// JDBC con connection y estado definidos.
try (PreparedStatement ps = connection.prepareStatement(
        "SELECT id FROM pedidos WHERE estado = ?")) {
    ps.setString(1, estado);
    try (ResultSet rs = ps.executeQuery()) {
        while (rs.next()) { /* leer campos esperados */ }
    }
}""","Solo para JDBC: requiere imports, conexión y columnas existentes."),
 "Ruby": ("""# Rails/ActiveRecord, si Pedido es un modelo definido.
pedidos = Pedido.where(estado: estado).limit(100)""","Solo con ActiveRecord; el modelo y columnas deben existir."),
 "Go": ("""// database/sql + MySQL. db y ctx se definen en tu aplicación.
rows, err := db.QueryContext(ctx,
    "SELECT id FROM pedidos WHERE estado = ?", estado)
if err != nil { return err }
defer rows.Close()
// Comprueba rows.Err() tras iterar.""","Ejemplo MySQL. PostgreSQL usa marcadores $1; adapta firma, imports y tipos."),
}
SECRETS = {
 "PHP": ("$password = getenv('DB_PASSWORD');\nif (!$password) { throw new RuntimeException('Falta DB_PASSWORD'); }",
         "Solo si hay una credencial REAL: configurar el secreto fuera del ZIP y rotar si estuvo expuesto."),
 "Python": ("import os\npassword = os.environ['DB_PASSWORD']",
            "Secretos solo en entorno/secret manager; nunca imprimirlos."),
 "JavaScript": ("// Backend Node.js, NO React ni navegador.\nconst password = process.env.DB_PASSWORD;\nif (!password) throw new Error('Falta DB_PASSWORD');",
                "Configurar en backend y evitar incluir en el bundle cliente."),
 "TypeScript": ("// Backend TypeScript, NO código frontend.\nconst password = process.env.DB_PASSWORD;\nif (!password) throw new Error('Falta DB_PASSWORD');",
                "No incluir secretos en bundles React, logs o respuestas."),
 "Java": ("String password = System.getenv(\"DB_PASSWORD\");\nif (password == null || password.isBlank()) throw new IllegalStateException(\"Falta DB_PASSWORD\");",
          "Configurar la variable en servidor; no compilar el valor literal."),
 "Ruby": ("password = ENV.fetch('DB_PASSWORD')", "Solo en el entorno del servidor."),
 "Go": ("password := os.Getenv(\"DB_PASSWORD\")\nif password == \"\" { return errors.New(\"falta DB_PASSWORD\") }",
        "Ejemplo para función que devuelve error; necesita imports y firmas adecuados."),
}
EVAL = {
 "PHP": ("$datos = json_decode($textoUsuario, true, 512, JSON_THROW_ON_ERROR);",
         "Solo si el formato admitido es JSON; no reemplaza arbitrariamente eval de expresiones."),
 "Python": ("import json\ndatos = json.loads(texto_usuario)",
            "Solo si la entrada es JSON y su esquema se valida; no sustituye cálculos."),
 "JavaScript": ("const datos = JSON.parse(textoUsuario);",
                "Solo si se espera JSON; no ejecuta expresiones JS."),
 "TypeScript": ("const datos: unknown = JSON.parse(textoUsuario);\n// Validar esquema antes de usar datos.",
                "Solo para JSON; requiere validación de esquema posterior."),
}
TLS = {
 "PHP": ("curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);\ncurl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2);",
         "Solo para cURL PHP con certificados CA confiables."),
 "Python": ("import requests\nresponse = requests.get(url, timeout=10)\nresponse.raise_for_status()",
            "Requests valida certificados por defecto; configurar CA confiable cuando corresponda."),
 "JavaScript": ("// Cliente HTTPS Node.js con validación TLS por defecto.\nconst response = await fetch(url);",
                "No desactivar rejectUnauthorized; verificar errores, certificados y timeouts."),
 "TypeScript": ("// Cliente HTTPS con validación TLS por defecto.\nconst response = await fetch(url);",
                "No desactivar rejectUnauthorized; verificar certificados confiables."),
}
HASH = {
 "PHP": ("$hash = password_hash($contrasena, PASSWORD_DEFAULT);\n$coincide = password_verify($contrasena, $hash);",
         "Solo para CONTRASEÑAS, después de planificar migración de hashes. No para checksums de archivos."),
 "Python": ("# Dependencia externa argon2-cffi\nfrom argon2 import PasswordHasher\nph = PasswordHasher()\nhash_guardado = ph.hash(contrasena)\nph.verify(hash_guardado, contrasena)",
            "Solo para contraseñas, con argon2-cffi instalado y compatibilidad comprobada."),
 "JavaScript": ("// Solo backend, con paquete argon2 instalado.\nconst hash = await argon2.hash(contrasena);\nconst coincide = await argon2.verify(hash, contrasena);",
                "Requiere paquete argon2, backend y migración comprobada."),
 "TypeScript": ("// Solo backend TypeScript, con paquete argon2.\nconst hash = await argon2.hash(contrasena);\nconst coincide = await argon2.verify(hash, contrasena);",
                "Requiere paquete argon2 instalado y migración de cuentas."),
 "Ruby": ("# Requiere la gema bcrypt.\nhash = BCrypt::Password.create(contrasena)\ncoincide = BCrypt::Password.new(hash) == contrasena",
          "Solo contraseñas con bcrypt y migración validada."),
}
ACTIONS = {
 "CS-CODE-01": ("Comprobar el formato real de entrada antes de sustituir evaluación dinámica por un parser o lista permitida.","Probar entradas válidas, malformadas e inesperadas."),
 "CS-CODE-02": ("Identificar argumentos externos y evitar concatenarlos en órdenes de shell.","Probar validación con argumentos benignos que incluyan caracteres especiales."),
 "CS-CODE-03": ("Rastrear origen de condiciones SQL; usar listas fijas y parámetros para valores.","Verificar parámetros, permisos y filtros en base de pruebas."),
 "CS-CODE-04": ("Restaurar verificación de certificados y nombre del servidor.","Probar certificados válidos, caducados o con hostname distinto."),
 "CS-CODE-05": ("Desactivar depuración y separar entornos de desarrollo y producción.","Comprobar que no se publiquen errores internos ni secretos."),
 "CS-CODE-06": ("Determinar si hay credencial real o marcador de ejemplo antes de modificar código.","Verificar configuración de secretos y rotación si corresponde."),
 "CS-CODE-07": ("Externalizar credenciales PHP reales y evitar incluirlas en ZIP públicos.","Verificar denegación HTTP a la configuración y rotar solo secretos expuestos."),
 "CS-CODE-08": ("Migrar cuentas antiguas a hashes antes de retirar la comparación en texto plano.","Probar autenticación con cuentas antiguas y nuevas en entorno de prueba."),
 "CS-CODE-09": ("Sustituir deserialización insegura por un formato con esquema validado.","Probar rechazo de objetos no permitidos y entradas malformadas."),
 "CS-CODE-10": ("Diferenciar checksum de contraseñas, firmas e integridad; escoger algoritmo adecuado.","Probar compatibilidad de datos existentes y migración de hashes."),
}


def language_of(path: str) -> str:
    return LANG.get(PurePosixPath(path).suffix.lower(), "Otro")


def secure_reference_for(path: str, rule: str) -> dict | None:
    lang = language_of(path)
    base = ("TypeScript" if path.lower().endswith(".tsx") else
            "JavaScript" if lang == "React" else lang)
    entry = None
    if rule == "CS-CODE-03":
        entry = SQL.get(base)
    elif rule in ("CS-CODE-06", "CS-CODE-07"):
        entry = SECRETS.get(base)
    elif rule == "CS-CODE-01":
        entry = EVAL.get(base)
    elif rule == "CS-CODE-04":
        entry = TLS.get(base)
    elif rule in ("CS-CODE-08", "CS-CODE-10"):
        entry = HASH.get(base)
    elif rule == "CS-CODE-09" and base == "Python":
        entry = ("import json\ndatos = json.loads(entrada)",
                 "Solo si se migró el formato a JSON y se valida el esquema.")
    if entry is None:
        return None
    code, conditions = entry
    if lang == "React":
        conditions += " La aplicación React debe delegar controles sensibles en el backend."
    return {
        "code": code, "language": lang, "source": "security_reference",
        "condition": "PATRÓN EDUCATIVO, NO PARCHE DEL PROYECTO. " + conditions,
    }


def actionable_guidance(rule: str, language: str) -> dict:
    action, test = ACTIONS.get(rule, (
        "Rastrear datos, comprobaciones y configuraciones reales.",
        "Realizar pruebas de regresión en un entorno aislado.",
    ))
    return {
        "steps": [action, "Adaptar la solución al framework, dependencias y versión del proyecto.",
                  "Solicitar revisión humana antes de modificar producción."],
        "tests": [test, "Probar que la funcionalidad original siga funcionando sin ejecutar muestras desconocidas."],
        "note": ("Recomendaciones de seguridad por reglas; no prueban una vulnerabilidad. "
                 "Lenguaje: " + language),
    }
