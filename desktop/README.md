# CyberShield Desktop — primera versión para Windows

Cliente Electron que usa **el mismo frontend React** de CyberShield, sin recortar
pantallas ni duplicar funciones. La API FastAPI, PostgreSQL, sensores, servidor
y Ollama **siguen ejecutándose por separado**.

## Requisitos

- Windows 10/11 x64; Node.js 22 LTS o compatible para construir.
- Backend CyberShield ejecutándose en Windows/WSL o en un servidor HTTPS.
- Frontend compilado (generará `frontend/dist`).
- Logo original `desktop/build/icon.ico` incluido en el paquete entregado.

## En una consola de Windows (PowerShell o Git Bash)

Desde la raíz del repositorio CyberShield:

```bash
cd frontend
npm ci
npm run build
cd ../desktop
npm install
npm run check
npm start
```

En la ventana inicial elige `http://127.0.0.1:8000` cuando FastAPI esté
accesible desde Windows en el mismo equipo; para otro equipo usa HTTPS y un
certificado verificable. Confirma que `/health` responda desde Windows.

## Crear el instalador .exe en Windows

```bash
cd desktop
npm run dist:win
```

Resultado esperado en `desktop/release/CyberShield Setup 0.1.0.exe` (el nombre
exacto depende de electron-builder). El ícono de la ventana y del instalador
proviene de `desktop/build/icon.ico`, el archivo entregado por el equipo.

## Límites de esta versión

- Es un **cliente de escritorio**: instalar el `.exe` no instala FastAPI,
  PostgreSQL, Wazuh ni Ollama. El backend debe estar operativo.
- Se mantiene el inicio de sesión y la autenticación del backend; el escritorio
  conserva tokens solo en su perfil local, como el frontend web.
- El proxy HTTP está limitado a `127.0.0.1` y rutas de la API CyberShield.
  Para servidores fuera de la computadora se requiere HTTPS.
- Para cambiar la dirección del servidor abre el menú **CyberShield** con
  **Alt** y selecciona **Cambiar servidor...**.
- El instalador inicial no estará firmado digitalmente; Windows puede mostrar
  una advertencia SmartScreen hasta contar con un certificado de firma.
- No distribuir instaladores de prueba como versión empresarial certificada.

## Seguridad y privacidad

Se utiliza Electron con `contextIsolation`, `sandbox`, `nodeIntegration:false`,
`webSecurity:true`, sin navegación arbitraria. No se guarda ni reescribe código
fuente enviado al analizador. Las peticiones se reenvían en memoria al backend.
Las URLs remotas por HTTP se rechazan para evitar enviar credenciales sin TLS.
