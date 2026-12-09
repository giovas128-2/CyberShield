import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import App from "./App";
import { getPreferences } from "./preferences/cybershieldPreferences";
import "./styles/styles.css";
import "./styles/enterprise-light.css";
import "./styles/ui-blue-themes.css";
import "./styles/ui-blue-modules.css";
import "./styles/ui-blue-contrast-fixes.css";
import "./styles/ui-blue-design-system.css";
import "./styles/ui-blue-complete-modules.css";
import "./styles/ui-blue-analysis-contrast.css";

// Evita un parpadeo del tema contrario al iniciar sesión.
const prefs = getPreferences();
document.documentElement.dataset.csTheme = prefs.theme;
document.documentElement.dataset.csDensity = prefs.density;
createRoot(document.getElementById("root")!).render(<StrictMode><App/></StrictMode>);
