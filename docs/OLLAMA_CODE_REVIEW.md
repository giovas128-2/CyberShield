# Revisión detallada de código con Ollama (propuesta)

Este módulo agrega `POST /ai/code-review` al backend de CyberShield. Es una primera fase: **no reemplaza** las recomendaciones de incidentes existentes. Incluye una pantalla para **pegar fragmentos**, pero aún no permite subir carpetas ni repositorios completos.

## Requisitos

- Backend FastAPI en funcionamiento y conexión de base de datos para autenticar usuarios.
- Ollama instalado y escuchando en `http://127.0.0.1:11434` en **el mismo entorno de red que el backend**.
- Modelo local de código descargado. Ejemplo:

```bash
ollama pull qwen2.5-coder:3b
ollama list
```

Configura opcionalmente en `backend/.env`:

```dotenv
CYBERSHIELD_OLLAMA_URL=http://127.0.0.1:11434
CYBERSHIELD_OLLAMA_MODEL=qwen2.5-coder:3b
```

**Nota:** si Ollama está en Windows y FastAPI corre dentro de WSL/Docker, localhost puede no apuntar al mismo servicio. Se debe resolver esa conectividad de manera segura antes de intentar analizar. Nunca expongas Ollama a Internet sin controles de acceso.

## Uso desde la interfaz

1. Ejecuta el backend con FastAPI y el frontend con `npm run dev`.
2. Inicia sesión con una cuenta CyberShield.
3. Abre **Gestión → Análisis de código IA** (`#/code-review`).
4. Selecciona el lenguaje, describe el contexto y pega un fragmento sin secretos.
5. Haz clic en **Analizar código** para consultar el endpoint.
6. Revisa hallazgos expandibles, soluciones, protecciones y limitaciones. Si Ollama no responde, la pantalla mostrará que únicamente se usaron reglas preliminares.

Para comprobar la compilación del frontend desde `frontend/`:

```bash
npm install
npm run build
```

Este flujo no ha sido probado todavía con un servidor Ollama real en una laptop; hay que validar la conectividad y rendimiento en el equipo de laboratorio.

## Solicitud

```http
POST /ai/code-review
Authorization: Bearer <JWT_DEL_USUARIO>
Content-Type: application/json

{
  "language": "python",
  "project_context": "API de autenticación de laboratorio",
  "code": "user_input = input()\nresult = eval(user_input)\nprint(result)"
}
```

La respuesta contiene `summary`, `findings`, `protections`, `code_improvements`, `priority_plan`, `limitations` y `engine`.

Cada hallazgo incluye gravedad, confianza, línea, evidencia, explicación, impacto, corrección, ejemplo de código seguro, verificación y referencia normativa si aplica.

## Principios de seguridad

- La API requiere JWT de usuario.
- El código se trata como datos, nunca como instrucciones del sistema ni como comandos ejecutables.
- No se ejecuta ni compila el código analizado.
- La entrada se limita a 30 000 caracteres y se rechazan algunos formatos evidentes de secretos.
- La comunicación con Ollama se restringe a loopback local.
- Si Ollama falla, se devuelve el resultado de reglas estáticas con una advertencia explícita.
- Los resultados generados por IA se consideran sospechas y deben validarse; ningún hallazgo generado por el modelo se marca como confirmado.
- Las reglas estáticas solo confirman la presencia de un patrón, no su explotación.
- El análisis no guarda por defecto el código suministrado en PostgreSQL.

## Pruebas

Desde `backend/`:

```bash
python -m unittest discover -s tests -p 'test_code_review_service.py'
```

Estas pruebas usan mocks y no requieren que Ollama esté iniciado, pero **no sustituyen una prueba integral** del endpoint y el modelo real.

## Pendientes para la segunda fase

1. Verificar y pulir la nueva página React/TypeScript con el modelo real, múltiples navegadores y pantalla móvil.
2. Integrar un analizador estático maduro (por ejemplo Bandit para Python, Semgrep con reglas revisadas o ESLint para JS/TS); las reglas actuales son intencionalmente limitadas.
3. Mejorar detección/redacción de secretos; un regex no garantiza protección de datos sensibles.
4. Añadir carga controlada de varios archivos, validando tamaños, tipos y límites de uso.
5. Agregar rate limiting, cuotas por usuario y medición de latencia.
6. Ejecutar pruebas de integración, cargas y revisión de seguridad.
7. Conectar las recomendaciones de incidentes existentes con información contextual verificada, sin mezclar telemetría observada con suposiciones del modelo.

No se afirma que esto esté desplegado, probado con Ollama real o integrado al frontend.
