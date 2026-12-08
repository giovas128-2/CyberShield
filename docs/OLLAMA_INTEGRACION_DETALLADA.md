# CyberShield: recomendaciones de código con Ollama local

Esta mejora está preparada **sobre la rama que ya incluye el catálogo, protecciones, comparación de proyectos y la pantalla existente de análisis**. No sustituye `App.tsx`, la barra lateral ni las rutas actuales.

## Qué cambia

- La pantalla **Análisis de proyectos** conserva los modos ZIP, archivos y GitHub.
- Si la persona activa la casilla de IA, las rutas de revisión utilizan **Ollama local**, no OpenAI ni otro proveedor remoto.
- Las reglas estáticas siguen funcionando sin IA y se ampliaron para detectar indicadores de contraseñas incluidas en configuraciones PHP y comparaciones heredadas de texto plano.
- El sistema elige hasta dos fragmentos pequeños y los entrega al **modelo local** con instrucciones defensivas; excluye de la muestra archivos cuyo nombre indica configuración o secretos. La revisión estática sí puede analizar esos archivos.
- Las reglas construyen cuatro secciones detalladas: hallazgos, protecciones, ejemplos y verificaciones. Ollama añade una interpretación breve cuando responde; si tarda demasiado, el informe por reglas se conserva. La interfaz mantiene todas las recomendaciones anteriores.
- No ejecuta código, no extrae ZIP a disco, no crea incidentes ni instala defensas.

## Configuración de prueba (Ubuntu WSL)

El backend y Ollama deben poder comunicarse por `127.0.0.1:11434`. El mismo backend debe tener la `DATABASE_URL` de laboratorio configurada y una sesión JWT válida.

```bash
ollama list
# Usa un modelo realmente instalado, por ejemplo qwen3:1.7b
export CYBERSHIELD_LOCAL_AI_ENABLED=1
export CYBERSHIELD_LOCAL_AI_MODEL=qwen3:1.7b
```

Estas variables son las que utiliza el **módulo de IA local del proyecto original**. No son las `CYBERSHIELD_OLLAMA_MODEL` de una prueba anterior.

Desde `backend/` ejecuta las pruebas disponibles:

```bash
python -m unittest discover -s tests -p 'test_local_code_explanation.py' -v
```

Desde `frontend/`:

```bash
npm run build
```

Después inicia tu backend/frontend de laboratorio como acostumbras, siempre con el modelo local ya disponible.

## Prueba con un ZIP

1. Ingresa con una cuenta de rol `engineer` o `admin`.
2. Abre **Análisis de proyectos** (`#/code-review`).
3. Elige **Proyecto ZIP** y sube un ZIP de hasta 8 MB sin secretos reales.
4. Describe el tipo de proyecto y activa **IA local con Ollama**.
5. Pulsa **Analizar seguridad**.
6. Revisa los hallazgos estáticos y las cuatro secciones opcionales explicadas por Ollama.

Para el ZIP de ejemplo **EslavaProyecto**, las reglas nuevas pueden señalar el indicador `permitir_password_texto` y una configuración PHP con valor compatible con credencial. Esto son **indicios que requieren confirmación**, no explotación comprobada.

## Límites y advertencias

- Con `qwen3:1.7b` las recomendaciones pueden ser menos precisas que con un modelo de mayor capacidad.
- La IA estudia **una muestra de hasta dos fragmentos, no el ZIP completo**. Con el rendimiento medido en CPU (48 tokens en 25,38 s), se limitó la respuesta del modelo a 96 tokens para reducir los tiempos de espera. El informe amplio procede de reglas estáticas, no de una auditoría del modelo a todo el proyecto.
- La redacción automática de secretos es limitada; no subas contraseñas, tokens reales o claves privadas. Tampoco compartas archivos `.git` ni configuraciones privadas innecesarias.
- Las propuestas y los ejemplos deben ser revisados y probados por el equipo.
- No se ha comprobado todavía esta rama con el entorno real del usuario. Antes de fusionarla, verifica build, tests, disponibilidad de Ollama, autenticación y funcionamiento previo del catálogo.
- No debes aplicar un `git pull` forzado a tu carpeta original, porque allí hay cambios sin confirmar. Usa un **worktree o una rama de pruebas** para la verificación.
