import { useEffect, useRef, useState, type FormEvent } from "react";
import { AlertTriangle, BrainCircuit, CheckCircle2, Code2, Loader2, ShieldCheck, X } from "lucide-react";
import { PageHeader } from "../components/ui";
import { analyzeCode } from "../services/codeReview";
import type { CodeReviewFinding, CodeReviewReport, ReviewSeverity } from "../types/codeReview";
import "./CodeReviewPage.css";

const EXAMPLE = ["user_input = input('Operación: ')", "resultado = eval(user_input)", "print(resultado)"].join("\n");
const LEVELS: Record<ReviewSeverity, string> = {
  critical: "Crítica",
  high: "Alta",
  medium: "Media",
  low: "Baja",
  info: "Informativa",
};
const CONFIDENCE: Record<string, string> = {
  high: "Alta",
  medium: "Media",
  low: "Baja",
};
const STATUS: Record<CodeReviewFinding["status"], string> = {
  confirmed_by_static_rule: "Patrón detectado por regla (no confirma explotación)",
  suspected: "Posible riesgo: requiere validación",
  recommendation: "Recomendación preventiva",
};

function Detail({ title, value, pre = false }: { title: string; value: string; pre?: boolean }) {
  if (!value.trim()) return null;
  return (
    <section className="code-review-detail">
      <h4>{title}</h4>
      {pre ? <pre><code>{value}</code></pre> : <p>{value}</p>}
    </section>
  );
}

function RecommendationList({ title, items }: { title: string; items: string[] }) {
  return (
    <section className="card code-review-section">
      <h3>{title}</h3>
      {items.length ? (
        <ol>{items.map((item, index) => <li key={index}>{item}</li>)}</ol>
      ) : (
        <p className="mu">No se generaron recomendaciones adicionales para esta sección.</p>
      )}
    </section>
  );
}

function FindingCard({ finding, index }: { finding: CodeReviewFinding; index: number }) {
  return (
    <details className="card code-review-finding" open={index === 0}>
      <summary>
        <span className={"code-review-severity severity-" + finding.severity}>
          {LEVELS[finding.severity]}
        </span>
        <span className="code-review-finding-title">{finding.title}</span>
        <span className="code-review-line">{finding.line != null ? "Línea " + finding.line : "Sin línea identificada"}</span>
      </summary>
      <div className="code-review-finding-body">
        <div className="code-review-meta">
          <span>{STATUS[finding.status]}</span>
          <span>Confianza: {CONFIDENCE[finding.confidence] ?? finding.confidence}</span>
          {finding.standard && <span>Referencia: {finding.standard}</span>}
        </div>
        <Detail title="Evidencia" value={finding.evidence} />
        <Detail title="¿Por qué ocurre?" value={finding.explanation} />
        <Detail title="¿Cuál sería el impacto?" value={finding.impact} />
        <Detail title="¿Cómo corregirlo?" value={finding.remediation} />
        <Detail title="Ejemplo de código o enfoque más seguro (verificar antes de utilizar)" value={finding.secure_example} pre />
        <Detail title="¿Cómo comprobar la corrección?" value={finding.verification} />
      </div>
    </details>
  );
}

export default function CodeReviewPage() {
  const [code, setCode] = useState("");
  const [language, setLanguage] = useState("python");
  const [context, setContext] = useState("");
  const [report, setReport] = useState<CodeReviewReport | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const requestRef = useRef<AbortController | null>(null);

  useEffect(() => () => requestRef.current?.abort(), []);

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (loading || code.trim().length < 10 || code.length > 30000) return;
    const controller = new AbortController();
    requestRef.current = controller;
    setReport(null);
    setError("");
    setLoading(true);

    try {
      const data = await analyzeCode(
        { code, language, project_context: context },
        controller.signal
      );
      if (!controller.signal.aborted) setReport(data);
    } catch (reason) {
      if (!controller.signal.aborted) {
        setError(
          reason instanceof Error
            ? reason.message
            : "No se pudo completar el análisis. Comprueba el backend y Ollama."
        );
      }
    } finally {
      if (requestRef.current === controller) {
        requestRef.current = null;
        setLoading(false);
      }
    }
  };

  const cancel = () => {
    requestRef.current?.abort();
    requestRef.current = null;
    setLoading(false);
  };

  const reset = () => {
    if (loading) cancel();
    setCode("");
    setContext("");
    setReport(null);
    setError("");
  };

  const detailed = report?.engine.startsWith("ollama:") ?? false;

  return (
    <div className="code-review-page">
      <PageHeader
        title="Análisis de código con IA"
        subtitle="Revisión defensiva de fragmentos de código con reglas preliminares y explicaciones de Ollama local."
      />
      <div className="code-review-banner">
        <ShieldCheck size={19} aria-hidden="true" />
        <div>
          <strong>El código no se ejecuta.</strong> No pegues contraseñas, tokens ni claves privadas.
          Solo se analiza el fragmento enviado; las alertas de IA requieren confirmación.
        </div>
      </div>

      <form className="card code-review-form" onSubmit={submit}>
        <div className="code-review-fields">
          <label>
            Lenguaje
            <select value={language} onChange={(event) => setLanguage(event.target.value)} disabled={loading}>
              <option value="python">Python</option>
              <option value="javascript">JavaScript</option>
              <option value="typescript">TypeScript / TSX</option>
              <option value="java">Java</option>
              <option value="sql">SQL</option>
              <option value="html">HTML</option>
              <option value="css">CSS</option>
              <option value="go">Go</option>
              <option value="bash">Bash</option>
              <option value="other">Otro</option>
            </select>
          </label>
          <label>
            Contexto del proyecto (opcional)
            <input
              maxLength={2000}
              value={context}
              disabled={loading}
              onChange={(event) => setContext(event.target.value)}
              placeholder="Ejemplo: API FastAPI de autenticación; entradas recibidas por HTTP"
            />
          </label>
        </div>
        <label className="code-review-editor-label" htmlFor="code-review-source">
          Código que deseas analizar
        </label>
        <textarea
          id="code-review-source"
          className="code-review-editor"
          value={code}
          maxLength={30000}
          spellCheck={false}
          disabled={loading}
          onChange={(event) => setCode(event.target.value)}
          placeholder="Pega aquí un fragmento de código (sin secretos)..."
          rows={13}
          required
          minLength={10}
        />
        <div className="code-review-editor-footer">
          <span className="mu">Hasta 30,000 caracteres. No se analiza un repositorio completo en esta versión.</span>
          <span className="mu">{code.length.toLocaleString("es-MX")} / 30,000</span>
        </div>
        <div className="code-review-actions">
          <button className="btn sm" type="submit" disabled={loading || code.trim().length < 10}>
            {loading ? <Loader2 className="spin" size={16} /> : <BrainCircuit size={16} />}
            {loading ? "Analizando…" : "Analizar código"}
          </button>
          {loading ? (
            <button type="button" className="btn sm gh" onClick={cancel}><X size={15} /> Cancelar</button>
          ) : (
            <>
              <button type="button" className="btn sm gh" onClick={() => { setLanguage("python"); setCode(EXAMPLE); setContext("Ejemplo didáctico: entrada de usuario"); setReport(null); setError(""); }}>Cargar ejemplo</button>
              <button type="button" className="btn sm gh" onClick={reset} disabled={!code && !report && !error}>Limpiar</button>
            </>
          )}
        </div>
      </form>

      {error && (
        <div role="alert" className="errbox code-review-error">
          <b>No se pudo analizar el código</b>
          {error}
        </div>
      )}

      {report && (
        <div className="code-review-results" aria-live="polite">
          <section className="card code-review-summary">
            <div className="code-review-result-head">
              <h2><Code2 size={20} /> Informe de seguridad</h2>
              <span className={detailed ? "code-review-engine active" : "code-review-engine fallback"}>
                {detailed ? "Ollama + reglas preliminares" : "Solo reglas preliminares"}
              </span>
            </div>
            {!detailed && (
              <div className="code-review-warning" role="status">
                <AlertTriangle size={18} />
                Ollama no respondió correctamente. El informe es parcial y no equivale a un análisis completo.
              </div>
            )}
            <p>{report.summary}</p>
            <p className="mu"><strong>Alcance:</strong> {report.scope || "Fragmento enviado"}</p>
            <p className="mu"><strong>Hallazgos reportados:</strong> {report.findings.length}</p>
          </section>

          <section className="code-review-findings">
            <h2>Hallazgos y correcciones</h2>
            {report.findings.length ? (
              report.findings.map((finding, index) => (
                <FindingCard finding={finding} index={index} key={index} />
              ))
            ) : (
              <div className="card code-review-no-findings">
                <CheckCircle2 size={20} />
                No se reportaron hallazgos en este fragmento. Esto no demuestra que el código sea seguro.
              </div>
            )}
          </section>

          <div className="code-review-grid">
            <RecommendationList title="Protecciones recomendadas" items={report.protections} />
            <RecommendationList title="Mejoras de calidad del código" items={report.code_improvements} />
          </div>
          <RecommendationList title="Plan de corrección por prioridad" items={report.priority_plan} />
          <section className="card code-review-section code-review-limitations">
            <h3>Limitaciones y verificaciones pendientes</h3>
            <ul>{report.limitations.map((item, index) => <li key={index}>{item}</li>)}</ul>
            <p>Revisa las soluciones y ejecuta tus pruebas en un entorno controlado antes de aplicar cambios.</p>
          </section>
        </div>
      )}
    </div>
  );
}
