import { Moon, Sun } from "lucide-react";
import { getPreferences, savePreferences, usePreferences } from "../preferences/cybershieldPreferences";

/** Cambia solo preferencias visuales locales; no modifica el backend. */
export function ThemeSwitch() {
  const { theme } = usePreferences();
  const nextTheme = theme === "light" ? "dark" : "light";
  const toLabel = nextTheme === "dark" ? "oscuro" : "claro";

  return (
    <button
      type="button"
      className="cs-theme-toggle"
      title={"Cambiar a CyberShield " + toLabel}
      aria-label={"Cambiar a tema " + toLabel}
      onClick={() => {
        savePreferences({ ...getPreferences(), theme: nextTheme });
      }}
    >
      {theme === "light" ? <Moon size={17} aria-hidden="true"/> : <Sun size={17} aria-hidden="true"/>}
      <span className="cs-theme-label">{theme === "light" ? "Modo oscuro" : "Modo claro"}</span>
    </button>
  );
}
