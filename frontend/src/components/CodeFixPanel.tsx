import { useState } from "react";
import { BrainCircuit, ClipboardCopy, Download, GitCompareArrows, Loader2, ShieldCheck, AlertTriangle } from "lucide-react";
import { api, ApiError } from "../api/client";
import { diffCodeFragments } from "../utils/codeDiff";
import "../styles/code-fix-panel.css";

export type CodePreview = {
  finding_id: string;
  file: string;
  line: number;
  start_line: number;
  end_line: number;
  redacted: boolean;
  lines: { number: number; text: string; highlight: boolean }[];
};
export type ProjectReviewContext = {
  technologies: string[];
  dependencies: string[];
  files: {
    path: string;
    imports: string[];
    functions_or_classes: string[];
    nearby_files: string[];
  }[];
  note: string;
};

export type CodeFixFinding = {
  id: string; file: string; line: number; rule: string;
  title: string; cwe: string;
};
type FixProposal = {
  mode: string; model?: string; diagnosis: string;
  replacement_code: string | null;
  example_code?: string | null;
  example_condition?: string | null;
  example_source?: string | null;
  example_language?: string;
  no_code_reason?: string;
  syntax_check?: {
    status: "parsed" | "syntax_issue" | "unsupported" | "no_code" | "redacted";
    method: string;
    executed: boolean;
    message: string;
    line?: number | null;
  };
  steps: string[]; tests: string[]; limitations: string[];
  automatic_application: boolean; human_review_required: boolean;
  note: string;
};

export default function CodeFixPanel({
  finding, preview, projectContext,
}: { finding: CodeFixFinding; preview?: CodePreview; projectContext?: ProjectReviewContext }) {
  const [proposal, setProposal] = useState<FixProposal | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [copied, setCopied] = useState(false);
  const [inputFormat, setInputFormat] = useState("unspecified");
  const selectedContext = projectContext?.files.find(file => file.path === finding.file);
  const fixContext = {
    technologies: projectContext?.technologies ?? [],
    dependencies: projectContext?.dependencies ?? [],
    imports: selectedContext?.imports ?? [],
    functions_or_classes: selectedContext?.functions_or_classes ?? [],
    nearby_files: selectedContext?.nearby_files ?? [],
  };
  const hasContext = Object.values(fixContext).some(items => items.length > 0);
  const shownCode = proposal?.replacement_code || proposal?.example_code || null;
  const conditionalOnly = Boolean(proposal?.example_code && !proposal?.replacement_code);
  const syntaxStatus = proposal?.syntax_check?.status;
  const invalidSyntax = syntaxStatus === "syntax_issue" || syntaxStatus === "redacted";
  const visualDiff = preview && shownCode
    ? diffCodeFragments(preview.lines.map(row => row.text), shownCode.split("\n"), preview.start_line)
    : null;

  async function generate() {
    if (!preview || loading) return;
    setError(""); setProposal(null); setCopied(false); setLoading(true);
    try {
      const response = await api<FixProposal>("/intelligence/code-review/suggest-fix", "POST", {
        file: finding.file, line: finding.line, rule: finding.rule,
        input_format: inputFormat,
        project_context: fixContext,
        excerpt: preview.lines.map(line => line.text).join("\n"),
      });
      setProposal(response);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "No se pudo consultar Ollama. Revisa el backend.");
    } finally {
      setLoading(false);
    }
  }

  async function copyCode() {
    if (!shownCode || invalidSyntax) return;
    try {
      await navigator.clipboard.writeText(shownCode);
      setCopied(true);
    } catch {
      setError("No se pudo copiar automáticamente. Selecciona el código manualmente.");
    }
  }

  function downloadDraft() {
    if (!proposal) return;
    const content = [
      "CYBERSHIELD AI - BORRADOR DE CORRECCIÓN, NO PROBADO",
      "Archivo: " + finding.file + ":" + finding.line,
      "Regla: " + finding.rule + " / " + finding.cwe,
      "", "DIAGNÓSTICO", proposal.diagnosis,
      "", "MOTIVO SI NO HAY CÓDIGO", !shownCode ? (proposal.no_code_reason || "Información insuficiente") : "Se incluyó un ejemplo o propuesta para revisar.",
      "", "SINTAXIS DEL FRAGMENTO", proposal.syntax_check?.message || "Sin revisión sintáctica.",
      "", conditionalOnly ? "EJEMPLO CONDICIONAL, NO PARCHE CONFIRMADO" : "CÓDIGO PROPUESTO SIN VERIFICAR", shownCode || "(sin código propuesto)",
      "", ...(conditionalOnly ? ["CONDICIÓN", proposal.example_condition || "Verificar el formato real de entrada."] : []),
      "", "PASOS", ...proposal.steps.map((step, i) => String(i + 1) + ". " + step),
      "", "PRUEBAS RECOMENDADAS", ...proposal.tests.map((step, i) => String(i + 1) + ". " + step),
      "", "LIMITACIONES", ...proposal.limitations,
      "", proposal.note,
      "No se han aplicado cambios al proyecto.",
    ].join("\n");
    const url = URL.createObjectURL(new Blob([content], { type: "text/plain;charset=utf-8" }));
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = "cybershield-" + finding.rule.toLowerCase() + "-borrador.txt";
    anchor.click();
    URL.revokeObjectURL(url);
  }

  if (!preview) {
    return <p className="cs-codefix-notice">
      Este hallazgo no tiene fragmento disponible. Las vistas de código están limitadas a los primeros 60 hallazgos.
    </p>;
  }

  return <section className="cs-codefix" aria-label="Comparador de código y propuesta de corrección">
    <div className="cs-codefix-heading">
      <div>
        <h4><GitCompareArrows size={17}/> Original y propuesta de corrección</h4>
        <p>{finding.file}:{finding.line} · {finding.cwe} · fragmento enmascarado de solo lectura</p>
      </div>
      <span><ShieldCheck size={14}/> No se aplica automáticamente</span>
    </div>

    {preview.redacted && <p className="cs-codefix-notice"><AlertTriangle size={15}/>
      Hay líneas ocultas o acortadas por precaución. El filtrado de secretos no es infalible.
    </p>}
    {finding.rule === "CS-CODE-01" && finding.file.toLowerCase().endsWith(".py") && <div className="cs-codefix-format">
      <label htmlFor="cs-codefix-input-format">¿Qué datos espera recibir esta función?</label>
      <select id="cs-codefix-input-format" value={inputFormat} onChange={event => {
        setInputFormat(event.target.value); setProposal(null); setCopied(false);
      }}>
        <option value="unspecified">No lo sé / todavía no definido</option>
        <option value="python_literals">Literales Python (listas, números, diccionarios)</option>
        <option value="json">JSON (datos en formato JSON)</option>
        <option value="other">Otro formato o expresiones matemáticas</option>
      </select>
      <p>Esto es una declaración del usuario, no un dato verificado del proyecto. La solución puede cambiar según el formato real.</p>
    </div>}
    <details className="cs-codefix-project-context">
      <summary>Contexto adicional para Ollama {hasContext ? "· pistas detectadas" : "· no disponible"}</summary>
      {hasContext ? <div className="cs-codefix-project-context-body">
        {([
          ["Tecnologías inferidas", fixContext.technologies],
          ["Dependencias declaradas", fixContext.dependencies],
          ["Importaciones identificadas", fixContext.imports],
          ["Funciones y clases del archivo", fixContext.functions_or_classes],
          ["Archivos en la misma carpeta", fixContext.nearby_files],
        ] as [string, string[]][]).filter(([, values]) => values.length > 0)
          .map(([label, values]) => <div key={label}>
            <strong>{label}</strong>
            <p>{values.join(" · ")}</p>
          </div>)}
        <small>Estas pistas no prueban que los paquetes estén instalados ni que las funciones se llamen entre sí.
          Solo se enviarán los nombres mostrados y el fragmento seleccionado a Ollama local al generar la propuesta.</small>
      </div> : <p>Sin metadatos de contexto para este archivo. La revisión utilizará únicamente el fragmento visible.</p>}
    </details>
    <div className="cs-codefix-columns">
      <div className="cs-codefix-column">
        <h5>Código original · vista parcial</h5>
        <div className="cs-codefix-code" aria-label="Código original con números de línea">
          {preview.lines.map(row =>
            <div key={row.number} className={row.highlight ? "cs-codefix-line is-risk" : "cs-codefix-line"}>
              <span>{row.number}</span><code>{row.text || " "}</code>
            </div>
          )}
        </div>
      </div>
      <div className="cs-codefix-column">
        <h5>{conditionalOnly ? "Patrón seguro de referencia · no es parche" : "Código propuesto · borrador"}</h5>
        {shownCode
          ? <pre className="cs-codefix-replacement"><code>{shownCode}</code></pre>
          : <div className="cs-codefix-placeholder">
              {proposal
                ? <div className="cs-codefix-no-patch">
                    <strong>Sin sustitución de código justificada</strong>
                    <p>{proposal.no_code_reason || "No hay información suficiente para proponer un cambio seguro."}</p>
                  </div>
                : "Pulsa «Generar propuesta» para revisar el hallazgo. Si no hay evidencia suficiente, se mostrarán pasos de verificación en lugar de inventar código."}
            </div>}
      </div>
    </div>
    {conditionalOnly && <p className="cs-codefix-notice"><AlertTriangle size={16}/>
      <span><strong>{proposal?.example_source === "security_reference" ? "Patrón educativo para este lenguaje, no sustitución del proyecto." : "Ejemplo condicionado, no corrección confirmada."}</strong> {proposal?.example_condition}</span>
    </p>}
    {proposal?.syntax_check && <div className={"cs-codefix-syntax " + proposal.syntax_check.status} role="status">
      {proposal.syntax_check.status === "parsed" ? <ShieldCheck size={17}/>
        : <AlertTriangle size={17}/>}
      <span>
        <strong>{proposal.syntax_check.status === "parsed" ? "Estructura sintáctica Python reconocida (AST)"
          : proposal.syntax_check.status === "syntax_issue" ? "Sintaxis Python pendiente de corrección"
          : proposal.syntax_check.status === "redacted" ? "Sintaxis no comprobable: contenido oculto"
          : proposal.syntax_check.status === "unsupported" ? "Sintaxis no comprobada para este lenguaje"
          : "Sin código que comprobar"}</strong>
        {proposal.syntax_check.line && " · Línea del fragmento: " + proposal.syntax_check.line}
        <small>{proposal.syntax_check.message}</small>
      </span>
    </div>}
    {visualDiff && <details className="cs-codefix-diff" aria-label="Diferencias visuales entre fragmentos">
      <summary className="cs-codefix-diff-header">
        <h5><GitCompareArrows size={16}/> Diferencias visuales entre fragmentos</h5>
        <div><span className="cs-codefix-minus">-{visualDiff.removed}</span>
          <span className="cs-codefix-plus">+{visualDiff.added}</span></div>
      </summary>
      <p>Rojo: líneas de la vista original. Verde: líneas del borrador. Comparación aproximada,
        NO un parche aplicable al archivo completo.</p>
      <div className="cs-codefix-diff-lines">
        {visualDiff.lines.map((line, index) => <div className={"cs-codefix-diff-line " + line.kind} key={index}>
          <span>{line.before ?? "·"}</span>
          <span>{line.after ?? "·"}</span>
          <b>{line.kind === "added" ? "+" : line.kind === "removed" ? "−" : " "}</b>
          <code>{line.text || " "}</code>
        </div>)}
      </div>
      {visualDiff.truncated && <p>Comparación acotada a los primeros 120 renglones por fragmento.</p>}
    </details>}
    <div className="cs-codefix-buttons">
      <button type="button" className="cs-codefix-main" onClick={generate} disabled={loading}>
        {loading ? <><Loader2 size={16} className="spin"/> Generando con Ollama...</>
          : <><BrainCircuit size={16}/> {proposal ? "Volver a generar propuesta" : "Generar propuesta con IA local"}</>}
      </button>
      {shownCode && <button type="button" onClick={copyCode} disabled={invalidSyntax}
        title={invalidSyntax ? "Revisa primero la sintaxis antes de copiar el código" : undefined}>
        <ClipboardCopy size={15}/> {copied ? "Copiado" : conditionalOnly ? "Copiar ejemplo" : "Copiar propuesta"}</button>}
      {proposal && <button type="button" onClick={downloadDraft}>
        <Download size={15}/> Descargar borrador</button>}
    </div>
    {error && <p className="cs-codefix-error" role="alert">{error}</p>}
    {proposal && <div className="cs-codefix-results" aria-live="polite">
      <section>
        <h5>{proposal.mode === "ollama_local_fix" ? "Interpretación de " + (proposal.model || "Ollama local") : "Guía basada en reglas locales"}</h5>
        <p>{proposal.diagnosis}</p>
      </section>
      <div className="cs-codefix-guides">
        <section>
          <h5>Pasos de implementación</h5>
          <ol>{proposal.steps.map((step, i) => <li key={i}>{step}</li>)}</ol>
        </section>
        <section>
          <h5>Cómo comprobarlo</h5>
          <ol>{proposal.tests.map((step, i) => <li key={i}>{step}</li>)}</ol>
        </section>
      </div>
      <section>
        <h5>Limitaciones</h5>
        <ul>{proposal.limitations.map((step, i) => <li key={i}>{step}</li>)}</ul>
        <p>{proposal.note}</p>
      </section>
    </div>}
    <p className="cs-codefix-foot">
      Propuesta no verificada: no compila ni ejecuta el código, no modifica el ZIP ni el repositorio y requiere revisión humana.
    </p>
  </section>;
}
