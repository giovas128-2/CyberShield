import { useEffect, useState } from "react";
import { Outlet, useLocation, useNavigate } from "react-router-dom";
import { Menu } from "lucide-react";
import { AlertModal } from "../components/AlertModal";
import { OriginChip } from "../components/OriginChip";
import { ThemeSwitch } from "../components/ThemeSwitch";
import { Sidebar, NAV } from "../components/Sidebar";
import { Toast } from "../components/Toast";
import { useCyberShieldData } from "../hooks/useCyberShieldData";
import { NoticeObserver } from "../components/NoticeObserver";
import { currentUserDisplay, usePreferences } from "../preferences/cybershieldPreferences";
import type { User } from "../types";

export function AppLayout({ user, onLogout }: { user: User; onLogout: () => void }) {
  const loc = useLocation();
  const nav = useNavigate();
  const ctx = useCyberShieldData(user);
  const prefs = usePreferences();
  useEffect(() => {
    document.documentElement.dataset.csTheme = prefs.theme;
    document.documentElement.dataset.csDensity = prefs.density;
  }, [prefs.theme, prefs.density]);
  const [menuOpen, setMenuOpen] = useState(false);
  const abiertos = ctx.incidents.filter((i) => i.status !== "resolved").length;
  const current = NAV.flatMap((g) => g.items).find(([p]) => loc.pathname.startsWith(p));

  useEffect(() => { setMenuOpen(false); }, [loc.pathname]);

  return (
    <div className="shell">
      <button type="button" className="cs-skip-button" onClick={() => document.getElementById("cs-main")?.focus()}>
        Ir al contenido principal
      </button>
      <Sidebar
        openIncidents={abiertos}
        notifications={ctx.notifications.length}
        status={{ stale: ctx.stale, demo: ctx.demo, online: ctx.stats.servidoresOnline, offline: ctx.stats.servidoresOffline, updatedAt: ctx.updatedAt }}
        open={menuOpen}
        onClose={() => setMenuOpen(false)}
      />

      <div className="shell-body">
        <header className="top">
          <button type="button" className="menu-btn" onClick={() => setMenuOpen(true)} aria-controls="cs-sidebar" aria-expanded={menuOpen} aria-label="Abrir menú"><Menu size={20} /></button>
          <span className="crumb">CyberShield <span>›</span> <b>{current?.[1] ?? "Detalle"}</b></span>
          <span className="sp" />
          <OriginChip demo={ctx.demo} stale={ctx.stale} at={ctx.updatedAt} />
          <ThemeSwitch />
          <div className="av">{user?.name?.slice(0, 2).toUpperCase()}</div>
          <div className="who" style={{ lineHeight: 1.2 }}>{user?.name}<div className="mu" style={{ fontSize: 11 }}>{currentUserDisplay().role}</div></div>
          <button className="lnk" style={{ color: "var(--mu)" }} onClick={onLogout}>Salir</button>
        </header>
        <main id="cs-main" tabIndex={-1} className="main"><Outlet context={ctx} /></main>
      </div>

      {ctx.alertInc && (
        <AlertModal
          inc={ctx.alertInc}
          onClose={() => ctx.setAlertInc(null)}
          onView={() => {
            ctx.setSelId(ctx.alertInc!.id);
            nav("/incidents");
            ctx.setAlertInc(null);
          }}
        />
      )}
      <NoticeObserver events={ctx.events} incidents={ctx.incidents}
        isLive={!ctx.demo && !ctx.stale && !ctx.loading} onToast={ctx.setToast} />
      <Toast toast={ctx.toast} onClose={() => ctx.setToast(null)} />
    </div>
  );
}
