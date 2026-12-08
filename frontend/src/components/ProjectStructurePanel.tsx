import { useState } from "react";
import { FileCode2, FolderTree, Layers3, Search, ShieldAlert } from "lucide-react";
import "../styles/project-structure.css";

export type ProjectStructureMap = {
  files_indexed: number;
  lines_indexed: number;
  languages: { name: string; files: number }[];
  folders: { path: string; files: number }[];
  files: {
    path: string;
    folder: string;
    language: string;
    lines: number;
    symbols: { name: string; kind: "class" | "function"; line: number }[];
    symbols_limited: boolean;
    symbol_extraction: string;
    findings_count: number;
  }[];
  note: string;
};

type Props = {
  data: ProjectStructureMap;
  selectedFile: string | null;
  onSelectFile: (file: string | null) => void;
};

const extractionLabel: Record<string, string> = {
  python_ast: "Python AST (sin ejecución)",
  javascript_heuristic: "Búsqueda heurística de símbolos",
  python_syntax_not_parsed: "Sintaxis Python no reconocida",
  none: "Sin extracción de símbolos",
};

export default function ProjectStructurePanel({ data, selectedFile, onSelectFile }: Props) {
  const [term, setTerm] = useState("");
  const entries = data.files.filter(file =>
    file.path.toLocaleLowerCase().includes(term.toLocaleLowerCase()) ||
    file.language.toLocaleLowerCase().includes(term.toLocaleLowerCase())
  );
  const active = data.files.find(file => file.path === selectedFile) ?? null;

  return <section className="cs-audit-card cs-project-map" aria-label="Mapa de archivos inspeccionados">
    <header className="cs-audit-card-heading">
      <span className="cs-audit-icon"><FolderTree size={22}/></span>
      <div><h2>Mapa del proyecto inspeccionado</h2>
        <p>Explora los archivos admitidos y selecciona uno para filtrar sus hallazgos.</p>
      </div>
      <span className="cs-audit-count">{data.files_indexed} archivos</span>
    </header>

    <div className="cs-project-map-metrics">
      <div><FileCode2 size={17}/><strong>{data.files_indexed}</strong><span>Archivos indexados</span></div>
      <div><Layers3 size={17}/><strong>{data.lines_indexed.toLocaleString("es-MX")}</strong><span>Líneas de texto</span></div>
      <div><FolderTree size={17}/><strong>{data.folders.length}</strong><span>Carpetas mostradas</span></div>
      <div><ShieldAlert size={17}/><strong>{data.files.filter(f => f.findings_count > 0).length}</strong><span>Archivos con indicios</span></div>
    </div>

    <div className="cs-project-map-languages" aria-label="Lenguajes y formatos reconocidos">
      {data.languages.map(item =>
        <span key={item.name}>{item.name} · {item.files}</span>
      )}
    </div>

    <div className="cs-project-map-body">
      <div className="cs-project-map-browser">
        <label htmlFor="cs-project-map-query"><Search size={15}/> Buscar archivo o lenguaje</label>
        <input id="cs-project-map-query" type="search" value={term}
          onChange={event => setTerm(event.target.value)}
          placeholder="Ej. auth.py o TypeScript"/>
        <div className="cs-project-map-list">
          {entries.map(file =>
            <button key={file.path} type="button"
              className={selectedFile === file.path ? "is-selected" : ""}
              aria-pressed={selectedFile === file.path}
              onClick={() => onSelectFile(selectedFile === file.path ? null : file.path)}>
              <FileCode2 size={16}/>
              <span><strong>{file.path}</strong><small>{file.language} · {file.lines} líneas</small></span>
              {file.findings_count > 0 && <em title="Coincidencias preliminares">{file.findings_count}</em>}
            </button>
          )}
          {entries.length === 0 && <p>No hay archivos que coincidan con esa búsqueda.</p>}
        </div>
      </div>

      <div className="cs-project-map-detail">
        {active ? <>
          <div className="cs-project-map-detail-head">
            <div><small>ARCHIVO SELECCIONADO</small><h3>{active.path}</h3></div>
            <button type="button" className="cs-project-map-clear" onClick={() => onSelectFile(null)}>Quitar filtro</button>
          </div>
          <p><strong>{active.language}</strong> · {active.lines} líneas · {active.findings_count} coincidencias preliminares</p>
          <p className="cs-project-map-parser">{extractionLabel[active.symbol_extraction] ?? "Extracción no verificada"}</p>
          {active.symbols.length > 0 ?
            <div className="cs-project-map-symbols">
              {active.symbols.map((symbol, index) =>
                <div key={symbol.line + ":" + symbol.name + ":" + index}>
                  <span>{symbol.kind === "class" ? "Clase" : "Función"}</span>
                  <strong>{symbol.name}</strong>
                  <small>Línea {symbol.line}</small>
                </div>
              )}
              {active.symbols_limited && <small>Solo se muestran los primeros 12 símbolos reconocidos.</small>}
            </div>
            : <p>No se extrajeron funciones o clases de este archivo. Esto no significa que esté vacío.</p>
          }
        </> : <>
          <span className="cs-project-map-detail-placeholder"><FolderTree size={30}/></span>
          <h3>Selecciona un archivo</h3>
          <p>Verás sus funciones o clases identificadas y los hallazgos asociados. La lista de riesgos se filtrará automáticamente.</p>
        </>}
      </div>
    </div>
    <p className="cs-project-map-disclaimer">{data.note}</p>
  </section>;
}
