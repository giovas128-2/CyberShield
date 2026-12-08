import { useState } from "react";
import type { ChangeEvent, DragEvent } from "react";
import {
  AlertCircle, AlertTriangle, ArrowRight, BrainCircuit, CheckCircle2,
  CircleHelp, Code2, FileArchive, FileCheck2, FileCode2, FileSearch, FolderOpen,
  Github, Info, Layers3, Loader2, LockKeyhole, Search, Shield,
  ShieldAlert, ShieldCheck, Sparkles, UploadCloud,
} from "lucide-react";
import { api, ApiError } from "../api/client";
import ProjectRecommendationReport from "../components/ProjectRecommendationReport";
import ProjectStructurePanel from "../components/ProjectStructurePanel";
import CodeFixPanel from "../components/CodeFixPanel";
import type { CodePreview, ProjectReviewContext } from "../components/CodeFixPanel";
import type { ProjectStructureMap } from "../components/ProjectStructurePanel";
import type { ProjectContext, ProjectAdvice } from "../components/ProjectRecommendationReport";
import "../styles/code-security-review.css";

type Finding = {
  id: string; file: string; line: number; rule: string;
  severity: string; title: string; cwe: string; recommendation: string;
  evidence: string; verification: string;
};
type Scan = {
  files_scanned: number; findings_total: number; findings: Finding[];
  analysis: { mode: string; summary: string; sections?: { title: string; explanation: string }[]; note?: string };
  note: string; execution: string;
  archive?: { zip_entries: number; skipped_noncode: number; skipped_oversized: number; skipped_binary: number; source_bytes: number };
  ai_files_sampled?: number;
  findings_limited?: boolean;
  project_advice?: ProjectAdvice;
  project_map?: ProjectStructureMap;
  code_previews?: CodePreview[];
  code_previews_limited?: boolean;
  project_context?: ProjectReviewContext;
};
type SourceFile = {path: string; content: string};

const permittedExtensions = [".py", ".js", ".jsx", ".ts", ".tsx", ".php", ".java", ".go", ".rb", ".yml", ".yaml", ".json", ".sql", ".env.example"];
const rules = [
  { id: "CWE-95", name: "Ejecución dinámica" },
  { id: "CWE-78", name: "Comandos del sistema" },
  { id: "CWE-89", name: "Posible inyección SQL" },
  { id: "CWE-295", name: "Verificación TLS" },
  { id: "CWE-489", name: "Modo de depuración" },
  { id: "CWE-798", name: "Posibles secretos embebidos" },
  { id: "CWE-256", name: "Contraseñas heredadas" },
  { id: "CWE-502", name: "Deserialización insegura" },
  { id: "CWE-327", name: "Algoritmos hash antiguos" },
];

function errorMessage(error: unknown): string {
  return error instanceof ApiError
    ? error.message
    : "No se pudo completar el análisis. Comprueba la API y la conexión.";
}
function severityTone(severity: string): string {
  const value = severity.toLowerCase();
  if (value === "critical") return "critical";
  if (value === "high") return "high";
  if (value === "medium") return "medium";
  return "low";
}
function severityLabel(severity: string): string {
  const labels: Record<string,string> = {critical:"Crítica",high:"Alta",medium:"Media",low:"Baja",info:"Informativa"};
  return labels[severity.toLowerCase()] || severity.toUpperCase();
}

export default function CodeSecurityReviewPage() {
  const [mode, setMode] = useState<"files" | "github" | "zip">("zip");
  const [zipFile, setZipFile] = useState<File | null>(null);
  const [files, setFiles] = useState<SourceFile[]>([]);
  const [owner, setOwner] = useState("");
  const [repo, setRepo] = useState("");
  const [branch, setBranch] = useState("");
  const [ai, setAi] = useState(false);
  const [result, setResult] = useState<Scan | null>(null);
  const [selectedFile, setSelectedFile] = useState<string | null>(null);
  const [openCodeFix, setOpenCodeFix] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [reading, setReading] = useState(false);
  const [dragging, setDragging] = useState(false);
  const [error, setError] = useState("");
  const [context, setContext] = useState<ProjectContext>({
    name: "", description: "", project_type: "unspecified",
    internet_exposed: false, uses_authentication: false,
    handles_sensitive_data: false,
  });

  function updateContext<K extends keyof ProjectContext>(key: K, value: ProjectContext[K]) {
    setContext(current => ({...current, [key]: value}));
    setResult(null);
    setError("");
  }

  async function readFiles(picked: File[]) {
    setResult(null);
    setError("");
    setFiles([]);
    if (!picked.length) return;
    if (
      picked.length > 20 ||
      picked.some(file => file.size > 60000 ||
        !permittedExtensions.some(extension => file.name.toLowerCase().endsWith(extension)))
    ) {
      setError("Selecciona como máximo 20 archivos de código permitidos, de hasta 60 KB cada uno.");
      return;
    }
    if (picked.reduce((total, file) => total + file.size, 0) > 180000) {
      setError("El contenido total no puede superar los 180 KB.");
      return;
    }
    setReading(true);
    try {
      const selected = await Promise.all(picked.map(async file => ({path: file.name, content: await file.text()})));
      if (selected.reduce((total, file) => total + new TextEncoder().encode(file.content).length, 0) > 180000) {
        throw new Error("Los archivos exceden los 180 KB permitidos.");
      }
      setFiles(selected);
    } catch (err) {
      setError(err instanceof Error ? err.message : "No se pudieron leer los archivos.");
    } finally {
      setReading(false);
    }
  }
  async function selectFiles(event: ChangeEvent<HTMLInputElement>) {
    await readFiles(Array.from(event.target.files || []));
    event.target.value = "";
  }
  function handleDrop(event: DragEvent<HTMLLabelElement>) {
    event.preventDefault();
    setDragging(false);
    void readFiles(Array.from(event.dataTransfer.files || []));
  }
  function selectZip(picked: File | null) {
    setZipFile(null);
    setError("");
    setResult(null);
    if (!picked) return;
    if (!picked.name.toLowerCase().endsWith(".zip")) {
      setError("Selecciona un archivo de proyecto con extensión .zip.");
    } else if (picked.size > 8_000_000 || picked.size === 0) {
      setError("El archivo ZIP debe pesar entre 1 byte y 8 MB.");
    } else {
      setZipFile(picked);
    }
  }
  async function zipToBase64(file: File): Promise<string> {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onerror = () => reject(new Error("No se pudo leer el archivo ZIP."));
      reader.onload = () => {
        const data = reader.result;
        if (typeof data !== "string" || !data.includes(",")) {
          reject(new Error("No se pudo codificar el archivo ZIP."));
          return;
        }
        resolve(data.slice(data.indexOf(",") + 1));
      };
      reader.readAsDataURL(file);
    });
  }
  function selectZipFromInput(event: ChangeEvent<HTMLInputElement>) {
    selectZip(event.target.files?.[0] ?? null);
    event.target.value = "";
  }
  function dropZip(event: DragEvent<HTMLLabelElement>) {
    event.preventDefault();
    setDragging(false);
    selectZip(event.dataTransfer.files?.[0] ?? null);
  }
  function parseGithub() {
    const value = owner.trim();
    const match = value.match(/^(?:https?:\/\/github\.com\/)?([\w.-]+)\/([\w.-]+?)(?:\.git)?\/?$/i);
    if (match) return {owner: match[1], repo: match[2]};
    return {owner: value, repo: repo.trim()};
  }
  async function run() {
    if (busy || reading) return;
    setBusy(true); setError(""); setResult(null); setSelectedFile(null); setOpenCodeFix(null);
    try {
      if (mode === "files" && !files.length) throw new Error("Primero selecciona al menos un archivo de código.");
      if (mode === "zip" && !zipFile) throw new Error("Selecciona un archivo .zip del proyecto.");
      const parsed = parseGithub();
      if (mode === "github" && (!parsed.owner || !parsed.repo)) {
        throw new Error("Indica el propietario y el repositorio público de GitHub.");
      }
      const path = mode === "files"
        ? "/intelligence/code-review/files"
        : mode === "github" ? "/intelligence/code-review/github" : "/intelligence/code-review/zip";
      const body = mode === "files" ? {files, use_ai: ai, context}
        : mode === "github" ? {...parsed, branch: branch.trim(), use_ai: ai, context}
        : {filename: zipFile!.name, archive_base64: await zipToBase64(zipFile!), use_ai: ai, context};
      const data = await api<Scan>(path, "POST", body);
      if (!Array.isArray(data?.findings)) throw new Error("El servidor devolvió una respuesta de análisis no válida.");
      setResult(data);
    } catch (err) {
      setError(err instanceof Error && !(err instanceof ApiError) ? err.message : errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  const critical = result?.findings.filter(f => f.severity.toLowerCase() === "critical").length || 0;
  const high = result?.findings.filter(f => f.severity.toLowerCase() === "high").length || 0;
  const shownFindings = (result?.findings ?? []).filter(f => !selectedFile || f.file === selectedFile);
  const hasSource = mode === "files" ? files.length > 0 : mode === "zip" ? Boolean(zipFile) : Boolean(parseGithub().owner && parseGithub().repo);

  return (
    <div className="cs-audit">
      <section className="cs-audit-hero">
        <div className="cs-audit-hero-main">
          <span className="cs-audit-eyebrow"><Shield size={14}/> CYBERSHIELD / APPLICATION SECURITY</span>
          <h1>Análisis de proyectos</h1>
          <p>Sube un ZIP, revisa GitHub o selecciona archivos. Describe para qué sirve tu aplicación y obtén hallazgos preliminares con protecciones sugeridas según la evidencia y tu contexto.</p>
          <div className="cs-audit-hero-tags">
            <span><CheckCircle2 size={15}/> Análisis estático</span>
            <span><LockKeyhole size={15}/> Sin ejecutar código</span>
            <span><ShieldCheck size={15}/> Sin modificar incidentes</span>
          </div>
        </div>
        <div className="cs-audit-hero-mark" aria-hidden="true"><ShieldCheck size={68} strokeWidth={1.4}/><div>CODE SECURITY</div></div>
      </section>

      <div className="cs-audit-layout">
        <div className="cs-audit-main">
          <section className="cs-audit-card">
            <header className="cs-audit-card-heading">
              <span className="cs-audit-icon"><FileSearch size={22}/></span>
              <div><h2>Nueva revisión de seguridad</h2><p>Selecciona el origen del código que deseas inspeccionar.</p></div>
              <span className="cs-audit-step">PASO 01</span>
            </header>

            <div className="cs-audit-source-options" role="group" aria-label="Origen del código">
              <button type="button" className={"cs-audit-source" + (mode === "files" ? " is-selected" : "")}
                aria-pressed={mode === "files"} disabled={busy || reading}
                onClick={() => {setMode("files");setAi(false);setResult(null);setError("");}}>
                <span className="cs-audit-source-icon"><FolderOpen size={24}/></span>
                <strong>Archivos locales</strong>
                <small>Sube archivos de tu equipo</small>
                <span className="cs-audit-source-check"><CheckCircle2 size={17}/></span>
              </button>
              <button type="button" className={"cs-audit-source" + (mode === "zip" ? " is-selected" : "")}
                aria-pressed={mode === "zip"} disabled={busy || reading}
                onClick={() => {setMode("zip");setAi(false);setResult(null);setError("");}}>
                <span className="cs-audit-source-icon"><FileArchive size={24}/></span>
                <strong>Proyecto ZIP</strong>
                <small>Analiza un proyecto comprimido real</small>
                <span className="cs-audit-source-check"><CheckCircle2 size={17}/></span>
              </button>
              <button type="button" className={"cs-audit-source" + (mode === "github" ? " is-selected" : "")}
                aria-pressed={mode === "github"} disabled={busy || reading}
                onClick={() => {setMode("github");setAi(false);setResult(null);setError("");}}>
                <span className="cs-audit-source-icon"><Github size={24}/></span>
                <strong>Repositorio GitHub</strong>
                <small>Consulta un repositorio público</small>
                <span className="cs-audit-source-check"><CheckCircle2 size={17}/></span>
              </button>
            </div>

            {mode === "files" ? (
              <div className="cs-audit-source-form">
                <label htmlFor="cs-audit-file-input" className={"cs-audit-dropzone" + (dragging ? " is-dragging" : "")}
                  onDragOver={event => {event.preventDefault();setDragging(true);}}
                  onDragLeave={() => setDragging(false)}
                  onDrop={handleDrop}>
                  <span className="cs-audit-upload-icon"><UploadCloud size={27}/></span>
                  <strong>Arrastra tus archivos aquí</strong>
                  <span>o <b>haz clic para seleccionarlos</b> desde tu equipo</span>
                  <small>Formatos de código permitidos · 20 archivos máximo · 60 KB por archivo · 180 KB en total</small>
                  <input id="cs-audit-file-input" className="cs-audit-file-input" type="file" multiple
                    disabled={busy || reading} onChange={selectFiles}
                    accept=".py,.js,.jsx,.ts,.tsx,.php,.java,.go,.rb,.yml,.yaml,.json,.sql,.env.example"
                    aria-label="Seleccionar archivos de código para analizar"/>
                </label>
                {reading && <p className="cs-audit-inline-status"><Loader2 size={15} className="spin"/> Leyendo archivos...</p>}
                {!!files.length && <div className="cs-audit-selected">
                  <div className="cs-audit-between"><strong><FileCheck2 size={17}/> Archivos preparados</strong><span>{files.length} / 20</span></div>
                  <div className="cs-audit-file-list">{files.map((f, i) =>
                    <span key={i} className="cs-audit-file-chip"><FileCode2 size={15}/>{f.path}</span>
                  )}</div>
                </div>}
              </div>
            ) : mode === "zip" ? (
              <div className="cs-audit-source-form">
                <label htmlFor="cs-audit-zip-input" className={"cs-audit-dropzone" + (dragging ? " is-dragging" : "")}
                  onDragOver={event => {event.preventDefault();setDragging(true);}}
                  onDragLeave={() => setDragging(false)}
                  onDrop={dropZip}>
                  <span className="cs-audit-upload-icon"><FileArchive size={28}/></span>
                  <strong>{zipFile ? zipFile.name : "Arrastra el ZIP de tu proyecto aquí"}</strong>
                  <span>{zipFile ? `${(zipFile.size / 1_000_000).toFixed(2)} MB seleccionados` : <>o <b>haz clic para seleccionar un ZIP</b></>}</span>
                  <small>Hasta 8 MB comprimidos · 160 archivos de código · 3 MB de código fuente UTF-8</small>
                  <input id="cs-audit-zip-input" className="cs-audit-file-input" type="file" accept=".zip,application/zip"
                    aria-label="Seleccionar proyecto ZIP para auditar" disabled={busy} onChange={selectZipFromInput}/>
                </label>
                <p className="cs-audit-hint"><Info size={15}/> Se excluyen dependencias, compilados y carpetas como node_modules y .git. No se descomprime en disco ni se ejecuta el proyecto.</p>
              </div>
            ) : (
              <div className="cs-audit-source-form cs-audit-github-form">
                <div className="cs-audit-field">
                  <label htmlFor="cs-audit-owner">Propietario o URL de GitHub</label>
                  <input id="cs-audit-owner" value={owner} disabled={busy} autoComplete="off"
                    onChange={event => {setOwner(event.target.value);setResult(null);}}
                    placeholder="usuario o https://github.com/usuario/repositorio"/>
                </div>
                <div className="cs-audit-field-grid">
                  <div className="cs-audit-field">
                    <label htmlFor="cs-audit-repo">Repositorio</label>
                    <input id="cs-audit-repo" value={repo} disabled={busy}
                      onChange={event => {setRepo(event.target.value);setResult(null);}}
                      placeholder="nombre-repositorio"/>
                  </div>
                  <div className="cs-audit-field">
                    <label htmlFor="cs-audit-branch">Rama <span>(opcional)</span></label>
                    <input id="cs-audit-branch" value={branch} disabled={busy}
                      onChange={event => {setBranch(event.target.value);setResult(null);}}
                      placeholder="Rama predeterminada"/>
                  </div>
                </div>
                <p className="cs-audit-hint"><Info size={15}/> Si escribes la URL completa, no necesitas llenar el campo repositorio. Solo se admiten repositorios públicos.</p>
              </div>
            )}


            <section className="cs-project-context" aria-label="Contexto del proyecto">
              <header className="cs-project-context-heading">
                <Info size={23}/>
                <div>
                  <h3>¿De qué trata tu proyecto?</h3>
                  <p>Describe la aplicación para que CyberShield proponga medidas acordes
                    a su uso. Lo declarado se diferencia de lo encontrado en el código.</p>
                </div>
                <span className="cs-project-context-step">PASO 02 · CONTEXTO</span>
              </header>

              <div className="cs-project-context-fields">
                <div className="cs-project-context-field">
                  <label htmlFor="cs-project-name">Nombre del proyecto (opcional)</label>
                  <input id="cs-project-name" value={context.name} maxLength={100} disabled={busy}
                    placeholder="Ej. Sistema de inventario"
                    onChange={event => updateContext("name", event.target.value)}/>
                </div>
                <div className="cs-project-context-field">
                  <label htmlFor="cs-project-type">¿Qué tipo de aplicación es?</label>
                  <select id="cs-project-type" value={context.project_type} disabled={busy}
                    onChange={event => updateContext("project_type", event.target.value as ProjectContext["project_type"])}>
                    <option value="unspecified">No especificado</option>
                    <option value="web">Aplicación web</option>
                    <option value="api">API / backend</option>
                    <option value="mobile">Aplicación móvil</option>
                    <option value="desktop">Aplicación de escritorio</option>
                    <option value="automation">Automatización / script</option>
                    <option value="other">Otro proyecto</option>
                  </select>
                </div>
                <div className="cs-project-context-field is-wide">
                  <label htmlFor="cs-project-description">¿Para qué sirve y quién lo utiliza?</label>
                  <textarea id="cs-project-description" rows={4} maxLength={1500}
                    placeholder="Ej. Aplicación web para controlar préstamos de equipos. Los empleados entran con usuario y contraseña y pueden consultar datos de clientes."
                    disabled={busy} value={context.description}
                    onChange={event => updateContext("description", event.target.value)}/>
                </div>
              </div>

              <div className="cs-project-context-checks" role="group" aria-label="Características que declaras sobre la aplicación">
                <strong>Selecciona solamente las características que conoces:</strong>
                <label><input type="checkbox" checked={context.internet_exposed} disabled={busy}
                  onChange={event => updateContext("internet_exposed", event.target.checked)}/>
                  La aplicación está disponible desde internet</label>
                <label><input type="checkbox" checked={context.uses_authentication} disabled={busy}
                  onChange={event => updateContext("uses_authentication", event.target.checked)}/>
                  Tiene usuarios, inicio de sesión o diferentes roles</label>
                <label><input type="checkbox" checked={context.handles_sensitive_data} disabled={busy}
                  onChange={event => updateContext("handles_sensitive_data", event.target.checked)}/>
                  Maneja datos personales, financieros u otra información sensible</label>
              </div>
              <p className="cs-project-context-warning"><LockKeyhole size={15}/>
                No incluyas contraseñas, tokens ni información confidencial en esta descripción.
                CyberShield analizará el código que elijas y distinguirá los indicios técnicos
                de las necesidades que indiques manualmente.</p>
            </section>

            <div className="cs-audit-ai-option">
              <div className="cs-audit-ai-icon"><BrainCircuit size={21}/></div>
              <div className="cs-audit-ai-copy"><strong>IA local con Ollama (sin enviar código a la nube)</strong>
                <span>{mode === "zip"
                  ? "Al activarla, CyberShield crea un informe detallado a partir de las reglas y Ollama agrega una interpretación breve de hasta dos fragmentos, sin enviar el código a la nube. Revisa y retira cualquier secreto antes de subirlo."
                  : "Opcional. Utiliza Ollama local para explicar una muestra acotada de código, sin llamar a servicios externos. Desactivado por defecto."}</span>
              </div>
              <label className="cs-audit-switch">
                <input type="checkbox" checked={ai} disabled={busy} onChange={event => setAi(event.target.checked)}
                  aria-label="Solicitar análisis opcional con Ollama local"/>
                <span aria-hidden="true"/>
              </label>
            </div>

            {error && <div className="cs-audit-error" role="alert"><AlertCircle size={19}/><span>{error}</span></div>}
            <button className="cs-audit-run" type="button" onClick={run} disabled={busy || reading} aria-busy={busy}>
              {busy ? <><Loader2 size={18} className="spin"/> Analizando archivos y buscando patrones...</> :
                <><Search size={19}/> Analizar seguridad <ArrowRight size={18}/></>}
            </button>
            <p className="cs-audit-form-foot"><LockKeyhole size={14}/> Análisis de archivos reales sin ejecución. Los hallazgos son preliminares; no demuestran explotación.</p>
          </section>

          {!result && <section className="cs-audit-empty cs-audit-card" aria-live="polite">
            <span className="cs-audit-empty-symbol"><FileSearch size={32}/></span>
            <div><h3>Tu informe aparecerá aquí</h3><p>{hasSource ? "El origen está listo. Pulsa «Analizar seguridad» para obtener un informe." : "Elige archivos o un repositorio público para comenzar. Los hallazgos incluirán archivo, línea, CWE y recomendación."}</p></div>
          </section>}

          {result && <div className="cs-audit-results" aria-live="polite">
            <section className="cs-audit-card cs-audit-results-summary">
              <div className="cs-audit-results-head"><span className="cs-audit-icon"><ShieldCheck size={22}/></span>
                <div><span className="cs-audit-kicker">REVISIÓN FINALIZADA</span><h2>Resultado del análisis</h2></div>
                <span className="cs-audit-status">Análisis completado</span>
              </div>
              <div className="cs-audit-kpis">
                <div><span>Archivos revisados</span><strong>{result.files_scanned}</strong><FileCode2 size={19}/></div>
                <div><span>Coincidencias</span><strong>{result.findings_total}</strong><Search size={19}/></div>
                <div><span>Críticas</span><strong>{critical}</strong><ShieldAlert size={19}/></div>
                <div><span>Altas</span><strong>{high}</strong><AlertTriangle size={19}/></div>
              </div>
              {result.archive && <div className="cs-audit-archive-stats">
                <div><strong>{result.archive.zip_entries}</strong><span>Entradas del ZIP</span></div>
                <div><strong>{result.archive.skipped_noncode}</strong><span>Archivos/carpetas excluidos</span></div>
                <div><strong>{result.archive.skipped_oversized + result.archive.skipped_binary}</strong><span>Archivos omitidos por tamaño o formato</span></div>
                <div><strong>{(result.archive.source_bytes / 1_000_000).toFixed(2)} MB</strong><span>Código inspeccionado</span></div>
              </div>}
              {result.findings_limited && <p className="cs-audit-hint">Se alcanzó el límite de hallazgos mostrados. Revisa y reduce el alcance del ZIP si necesitas más detalle.</p>}
              <div className="cs-audit-engine"><Sparkles size={18}/><div>
                <strong>Motor: {result.analysis.mode === "ollama_local_code" ? "Informe detallado por reglas + interpretación breve con Ollama" : result.analysis.mode === "llm_code_review" ? "Análisis estático + revisión de fragmentos mediante IA" : result.analysis.mode === "llm_explanation" ? "Reglas estáticas + explicación con IA" : "Análisis estático real mediante reglas"}</strong>
                <p>{result.analysis.summary}</p>
              </div></div>
              {Array.isArray(result.analysis.sections) && result.analysis.sections.length > 0 && (
                <div className="cs-audit-local-detailed" style={{display:"grid",gap:12,marginTop:16}}>
                  <strong>{result.analysis.mode === "ollama_local_code" ? "Informe detallado por reglas + interpretación de Ollama local" : "Informe detallado por reglas locales (Ollama no disponible)"}</strong>
                  {result.analysis.sections.map((section, index) => (
                    <section key={index} className="cs-audit-card" style={{padding:16}}>
                      <h3 style={{margin:"0 0 8px"}}>{section.title}</h3>
                      <p style={{whiteSpace:"pre-wrap",overflowWrap:"anywhere",margin:0}}>{section.explanation}</p>
                    </section>
                  ))}
                  <p className="cs-audit-muted">{result.analysis.note || "El modelo revisó muestras limitadas. Confirma cada recomendación."}</p>
                </div>
              )}
              <p className="cs-audit-muted">{result.note}</p>
              {typeof result.ai_files_sampled === "number" && <p className="cs-audit-muted">IA: {result.ai_files_sampled} archivos examinados parcialmente mediante fragmentos. Los resultados son hipótesis y requieren validación.</p>}
            </section>

            {result.project_map && <ProjectStructurePanel data={result.project_map} selectedFile={selectedFile} onSelectFile={setSelectedFile} />}

            {result.project_advice && <ProjectRecommendationReport report={result.project_advice}/>} 

            <section className="cs-audit-card">
              <header className="cs-audit-card-heading"><span className="cs-audit-icon"><Layers3 size={22}/></span>
                <div><h2>Hallazgos y recomendaciones</h2><p>{selectedFile ? `Filtrando: ${selectedFile}` : "Coincidencias de patrones que requieren revisión del contexto."}</p></div>
                <span className="cs-audit-count">{shownFindings.length} hallazgos</span>
              </header>
              {selectedFile && <button type="button" className="cs-project-map-clear" onClick={() => setSelectedFile(null)}>Mostrar todos los archivos</button>}
              {result.code_previews_limited && <p className="cs-audit-hint">Solo se prepararon vistas de código para los primeros 60 hallazgos; el escaneo puede contener más coincidencias.</p>}
              {shownFindings.length === 0 ? <div className="cs-audit-clear">
                <CheckCircle2 size={30}/><div><strong>{selectedFile ? "No hay coincidencias mostradas para este archivo" : "No se detectaron coincidencias con las reglas actuales"}</strong><p>Esto no garantiza que el código esté libre de vulnerabilidades. Revisa también dependencias, configuración y lógica de negocio.</p></div>
              </div> : <div className="cs-audit-findings">
                {shownFindings.map((item, index) => <article className="cs-audit-finding" key={item.id}>
                  <div className="cs-audit-finding-head">
                    <div className="cs-audit-finding-number">{String(index + 1).padStart(2,"0")}</div>
                    <div><h3>{item.title}</h3><p><FileCode2 size={15}/>{item.file}:{item.line} <span>·</span> {item.rule}</p></div>
                    <div className="cs-audit-finding-badges">
                      <span className={"cs-audit-severity cs-audit-severity-" + severityTone(item.severity)}>{severityLabel(item.severity)}</span>
                      <span className="cs-audit-cwe">{item.cwe}</span>
                    </div>
                  </div>
                  <div className="cs-audit-finding-details">
                    <div className="cs-audit-recommendation"><CheckCircle2 size={19}/><div><strong>Recomendación</strong><p>{item.recommendation}</p></div></div>
                    {item.evidence && <div className="cs-audit-finding-note"><Info size={15}/><span>{item.evidence}</span></div>}
                    {item.verification && <div className="cs-audit-finding-note"><CircleHelp size={15}/><span>{item.verification === "unverified" ? "Pendiente de verificación humana" : item.verification}</span></div>}
                    <button type="button" className="cs-codefix-toggle" aria-expanded={openCodeFix === item.id}
                      onClick={() => setOpenCodeFix(openCodeFix === item.id ? null : item.id)}>
                      <FileCode2 size={15}/> {openCodeFix === item.id ? "Cerrar código y recomendaciones" : "Ver código y proponer corrección"}
                    </button>
                  </div>
                  {openCodeFix === item.id && <CodeFixPanel key={item.id} finding={item}
                    projectContext={result.project_context}
                    preview={result.code_previews?.find(preview => preview.finding_id === item.id)} />}
                </article>)}
              </div>}
            </section>
          </div>}
        </div>

        <aside className="cs-audit-aside">
          <section className="cs-audit-card cs-audit-rules">
            <header className="cs-audit-card-heading"><span className="cs-audit-icon"><Code2 size={20}/></span>
              <div><h2>¿Qué revisa CyberShield?</h2><p>Reglas de detección disponibles.</p></div>
            </header>
            <div className="cs-audit-rules-list">{rules.map(rule => <div key={rule.id}>
              <span className="cs-audit-rule-dot"/><div><strong>{rule.name}</strong><small>{rule.id}</small></div>
            </div>)}</div>
            <p className="cs-audit-rules-foot"><Info size={16}/> Un hallazgo es preliminar y no demuestra explotación ni compromiso.</p>
          </section>
          <section className="cs-audit-aside-help">
            <span className="cs-audit-help-icon"><LockKeyhole size={19}/></span>
            <h3>Revisión responsable</h3>
            <p>No subas contraseñas, claves privadas, tokens ni información confidencial. En GitHub, utiliza únicamente repositorios públicos que tengas autorización para revisar.</p>
            <div><CheckCircle2 size={16}/> Archivos: hasta 20 seleccionados, o 160 en ZIP</div>
            <div><CheckCircle2 size={16}/> Sin ejecución de código</div>
            <div><CheckCircle2 size={16}/> Recomendaciones por CWE</div>
          </section>
        </aside>
      </div>
    </div>
  );
}
