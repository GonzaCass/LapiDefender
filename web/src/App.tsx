import { useCallback, useEffect, useRef, useState } from "react";
import type { Definitions, FileInfo, Overview, ScanResult, ScanStatus, Update } from "./api";
import { canIsolate } from "./api";
import { invoke } from "./kit/ipc";
import { cn, errText, num } from "./kit/lib";
import { ResizeEdges, useWindowChrome } from "./kit/window";
import { AboutPage, ChangesPage, OfflinePage, RepairPage, StolenPage, SystemPage, VaultPage } from "./pages";
import { Icon, Px, Shield, type IconName } from "./pixel";
import { ResultsPage } from "./results";
import { Bar, Box, Btn, confirm, fail, Feedback, Muted, Tag, toast } from "./ui";

export type Page = "home" | "results" | "system" | "changes" | "repair" | "offline" | "vault" | "stolen" | "about";
const NAV: [Page, string, IconName][] = [
  ["home", "Inicio", "home"], ["results", "Resultados", "list"], ["system", "Win+R y sistema", "prompt"], ["changes", "Antes y después", "camera"], ["repair", "Reparaciones", "wrench"],
  ["offline", "Recuperación", "rescue"], ["vault", "Cuarentena", "box"], ["stolen", "¿Me robaron?", "alert"],
];
type Hero = { title: string; text: string; color?: string };
const READY: Hero = { title: "LISTO PARA ANALIZAR", text: "Elegí un análisis. Antes de mover cualquier archivo te mostramos la lista para que confirmes." };
type Running = { label: string; status: ScanStatus | null };
export type Finished = { result: ScanResult; file: FileInfo | null; isolated: string[] };

function verdict(r: ScanResult): Hero {
  const bad = r.detections.filter(canIsolate).length;
  if (bad) return { title: "AMENAZAS ENCONTRADAS", color: "var(--color-red)", text: `${bad === 1 ? "Se encontró 1 archivo peligroso. Revisalo" : `Se encontraron ${bad} archivos peligrosos. Revisalos`} en Resultados antes de aislar.` };
  if (r.detections.length) return { title: "HAY COSAS PARA REVISAR", color: "var(--color-amber)", text: "No hay malware conocido, pero algunos archivos tienen rasgos sospechosos." };
  if (r.cancelled) return { title: "ANALISIS DETENIDO", color: "var(--color-amber)", text: "Detuviste el análisis antes de terminar." };
  return { title: "TODO LIMPIO", color: "var(--color-green)", text: "No se encontró malware conocido en lo que se revisó." };
}

export function App() {
  const maximized = useWindowChrome();
  const [page, setPage] = useState<Page>("home");
  const [o, setOverview] = useState<Overview | null>(null);
  const [hero, setHero] = useState<Hero>(READY);
  const [running, setRunning] = useState<Running | null>(null);
  const [done, setDone] = useState<Finished | null>(null);
  const [lastScan, setLastScan] = useState(() => localStorage.getItem("ld.lastScan") ?? "nunca");
  const [audits, setAudits] = useState(0);
  const [hovering, setHovering] = useState(false);
  const [updateText, setUpdateText] = useState("");
  const timer = useRef<ReturnType<typeof setInterval>>(undefined);
  const content = useRef<HTMLElement>(null);

  const go = useCallback((next: Page) => { setPage(next); content.current?.scrollTo(0, 0); }, []);

  const scan = useCallback(async (mode: "quick" | "full" | "path", paths: string[] = []) => {
    try { await invoke("StartScan", { mode, paths }); } catch (e) { return fail(e); }
    go("home");
    setRunning({ label: mode === "quick" ? "Análisis rápido" : mode === "full" ? "Discos completos" : paths.length > 1 ? `${paths.length} elementos` : paths[0], status: null });
    setHero({ title: "ANALIZANDO...", color: "var(--color-cyan)", text: "Podés seguir usando la PC. No se mueve ningún archivo sin tu confirmación." });
    clearInterval(timer.current);
    let ended = false;
    timer.current = setInterval(async () => {
      let status: ScanStatus;
      try { status = await invoke<ScanStatus>("ScanStatus"); } catch { return; }
      if (ended) return;
      if (!status.finished) return setRunning(r => r && { ...r, status });
      ended = true;
      clearInterval(timer.current);
      setRunning(null);
      if (!status.finished.ok) return setHero({ title: "NO SE PUDO ANALIZAR", color: "var(--color-red)", text: status.finished.error });
      const { result } = status.finished;
      const when = new Date().toLocaleString("es-AR", { dateStyle: "short", timeStyle: "short" });
      localStorage.setItem("ld.lastScan", when);
      setLastScan(when);
      setHero(verdict(result));
      // Si se analizó un solo archivo se muestra su ficha. En una carpeta FileInfo falla y queda solo la lista.
      const file = paths.length === 1 && !result.cancelled ? await invoke<FileInfo>("FileInfo", { path: paths[0] }).catch(() => null) : null;
      setDone({ result, file, isolated: [] });
      if (file || result.detections.length || result.rules_warning) go("results");
    }, 400);
  }, [go]);

  const reload = useCallback(async () => {
    const next = await invoke<Overview>("Overview");
    setOverview(next);
    if (next.pendingScan) scan("path", [next.pendingScan]);
  }, [scan]);

  const checkUpdate = useCallback(async (silent: boolean) => {
    try {
      const u = await invoke<Update>("CheckUpdate");
      if (!u.update_available) { if (!silent) setUpdateText(`Estás al día (${u.current_version}).`); return; }
      setUpdateText(`Hay una versión nueva: ${u.latest_version}.`);
      if (!u.download_url) return;
      const notes = (u.notes ?? "").replace(/\*\*(.+?)\*\*/g, "$1").replace(/`([^`]+)`/g, "$1").replace(/^#+\s*/gm, "");
      const ok = await confirm({ title: "ACTUALIZACION", ok: "Descargar e instalar", kind: "good", body: <><p>Está disponible <b>{u.latest_version}</b> (tenés {u.current_version}).</p><p className="bg-rail p-2.5 text-[12px] whitespace-pre-wrap">{notes}</p></> });
      if (ok) toast((await invoke<{ message: string }>("InstallUpdate", { url: u.download_url })).message);
    } catch (e) { if (!silent) setUpdateText(errText(e)); }
  }, []);

  useEffect(() => { reload().catch(fail); const t = setTimeout(() => checkUpdate(true), 2500); return () => clearTimeout(t); }, [reload, checkUpdate]);
  // Mientras se bajan definiciones nuevas se actualiza el contador.
  useEffect(() => {
    if (!o?.automatic.updating) return;
    const t = setTimeout(() => invoke<Definitions>("DefinitionStatus").then(automatic => setOverview(v => v && { ...v, automatic })).catch(() => setOverview(v => v && { ...v, automatic: { ...v.automatic, updating: false } })), 1200);
    return () => clearTimeout(t);
  }, [o]);
  useEffect(() => {
    Object.assign(window, { __drop: (ev: { kind: string; paths?: string[] }) => {
      setHovering(ev.kind === "enter");
      if (ev.kind !== "drop" || !ev.paths?.length) return;
      if (running) toast("Esperá a que termine el análisis en curso.", true); else scan("path", ev.paths);
    } });
  }, [running, scan]);

  const pick = async () => {
    const folder = await confirm({ title: "QUE QUERES ANALIZAR", ok: "Una carpeta", cancel: "Un archivo", kind: "main", body: <p>¿Querés analizar una carpeta entera o un solo archivo?</p> });
    try { const { path } = await invoke<{ path: string | null }>("PickPath", { folder }); if (path) scan("path", [path]); } catch (e) { fail(e); }
  };
  const badges: Partial<Record<Page, number>> = { results: done?.result.detections.length, vault: o?.vault };
  const navButton = ([id, label, icon]: (typeof NAV)[number]) => (
    <button key={id} type="button" aria-current={page === id ? "page" : undefined} onClick={() => go(id)} className={cn("flex w-full items-center gap-2.5 border-l-3 border-transparent px-2 py-2 text-left text-muted hover:bg-panel hover:text-ink", id === "stolen" && "text-amber", page === id && "border-cyan bg-raised text-ink")}>
      <Icon name={icon} className="size-4 shrink-0" /><span className="flex-1">{label}</span>
      {!!badges[id] && <b className={cn("min-w-5 px-1 text-center text-[11px]", id === "vault" ? "bg-violet" : "bg-red text-bg")}>{badges[id]}</b>}
    </button>
  );
  const winButton = (action: string, label: string, sign: string) => <button type="button" aria-label={label} title={label} onClick={() => window.ipc?.postMessage(`win:${action}`)} className={cn("h-full w-12 font-bold text-muted hover:bg-raised hover:text-ink", action === "close" && "hover:bg-red hover:text-bg")}>{sign}</button>;
  const s = running?.status;

  return (
    <div className="flex h-full flex-col">
      <div className="pointer-events-none fixed inset-0 z-40 crt" aria-hidden />
      <ResizeEdges maximized={maximized} />
      <header data-drag className="flex h-11.5 shrink-0 items-center gap-3 border-b-3 border-line bg-rail pl-4">
        <Shield className="size-7" /><Px text="LAPIDEFENDER" />
        <span className="bg-panel px-2 text-[11px] text-muted px-edge-2">v{o?.version ?? "–"}</span>
        {o && <span className={cn("bg-panel px-2 text-[11px] px-edge-2", o.admin ? "text-green" : "text-amber")}>{o.admin ? "ADMIN" : "USUARIO"}</span>}
        <div className="ml-auto flex h-full">{winButton("min", "Minimizar", "_")}{winButton("max", maximized ? "Restaurar" : "Maximizar", "□")}{winButton("close", "Cerrar", "X")}</div>
      </header>
      <div className="flex min-h-0 flex-1">
        <nav className="flex w-56 shrink-0 flex-col gap-1.5 overflow-y-auto border-r-3 border-line bg-rail px-3 py-3.5">
          {NAV.map(navButton)}
          <div className="mt-auto grid gap-1.5">
            {navButton(["about", "Ajustes", "info"])}
            {o && !o.admin && <div className="bg-panel p-2.5 text-[11.5px] text-amber"><p className="mb-2">Sin permisos de administrador algunas carpetas y registros quedan sin revisar.</p><Btn small onClick={() => invoke("RelaunchAdmin").catch(fail)}>Reiniciar como admin</Btn></div>}
          </div>
        </nav>
        <main ref={content} className="min-w-0 flex-1 overflow-y-auto px-6.5 pt-5.5 pb-10">
          <div key={page} className="max-w-245 animate-blip">
            {page === "home" && <>
              <Box className="flex items-center gap-6.5 px-6.5 py-5.5">
                <Shield alert={hero.color === "var(--color-red)"} className="size-32 shrink-0 animate-bob" />
                <div className="min-w-0">
                  <Px text={hero.title} size={4} color={hero.color} />
                  <p className="mt-2.5 mb-3.5 max-w-140 text-muted">{hero.text}</p>
                  <div className="flex flex-wrap gap-3">
                    <Stat label="firmas de malware" value={o ? num(o.hashes + o.automatic.additional_hashes) : "–"} /><Stat label="en cuarentena" value={o ? num(o.vault) : "–"} /><Stat label="último análisis" value={lastScan} />
                  </div>
                </div>
              </Box>
              {running ? (
                <Box className="mt-5 p-5.5">
                  <div className="mb-3.5 flex items-center gap-3.5"><Px text="ANALIZANDO" /><span className="truncate text-muted">{running.label}</span></div>
                  <Bar />
                  <div className="my-4 grid grid-cols-4 gap-3"><Stat label="archivos revisados" value={num(s?.counts?.scanned ?? 0)} /><Stat label="omitidos" value={num(s?.counts?.skipped ?? 0)} /><Stat label="sin acceso" value={num(s?.counts?.errors ?? 0)} /><Stat label="tiempo" value={`${Math.round(s?.elapsed ?? 0)} s`} /></div>
                  <Btn kind="ghost" onClick={() => invoke("CancelScan").catch(fail)}>Detener</Btn>
                </Box>
              ) : <>
                <h2 className="mt-5.5 mb-3"><Px text="ELEGI UN ANALISIS" size={2} /></h2>
                <div className="grid gap-3.5 min-[1060px]:grid-cols-3">
                  <Mode icon="bolt" title="Rápido" recommended onClick={() => scan("quick")}>Descargas, escritorio, inicio, AppData, Temp y los programas que están abiertos. Un par de minutos.</Mode>
                  <Mode icon="disk" title="Discos completos" onClick={() => scan("full")}>Todas las unidades fijas. Tarda más; podés seguir usando la PC.</Mode>
                  <Mode icon="folder" title="Elegir carpeta" onClick={pick}>Un archivo o una carpeta puntual, por ejemplo un pendrive o algo que bajaste. También podés arrastrarlos a esta ventana.</Mode>
                </div>
                {o?.admin && <Muted className="mt-3">Con permisos de administrador, Windows no deja arrastrar archivos desde el Explorador. Usá clic derecho y <b>Analizar con LapiDefender</b>, o «Elegir carpeta».</Muted>}
                <button type="button" onClick={() => { go("system"); setAudits(n => n + 1); }} className="m-[3px] mt-5.5 flex w-[calc(100%-6px)] items-center gap-4 bg-linear-to-r from-[#2a1d05] to-panel to-60% px-4.5 py-4 text-left px-edge [--edge:var(--color-amber)] hover:brightness-112">
                  <Icon name="prompt" className="size-8 shrink-0" />
                  <span className="flex-1"><b className="mb-0.5 block text-[14px] text-amber">¿Una página te pidió apretar Win + R y pegar algo?</b><small className="text-[12px] text-muted">Es la trampa «ClickFix» (falso captcha o «verificá que sos humano»). Revisamos el historial de Win+R, el inicio automático, las tareas programadas y los navegadores.</small></span>
                  <span className="m-[3px] shrink-0 bg-violet px-4 py-2 font-bold text-white uppercase px-key">Revisar ahora ▶</span>
                </button>
              </>}
            </>}
            {page === "results" && <ResultsPage done={done} hasKey={!!o?.vtKey} go={go} onIsolated={(paths: string[]) => { setDone(d => d && { ...d, isolated: [...d.isolated, ...paths] }); reload().catch(fail); }} />}
            {page === "repair" && <RepairPage />}
            {page === "vault" && <VaultPage onChange={() => reload().catch(fail)} />}
            {page === "stolen" && <StolenPage go={go} />}
            {page === "about" && o && <AboutPage o={o} reload={reload} setOverview={setOverview} updateText={updateText} checkUpdate={() => checkUpdate(false)} />}
          </div>
          {/* Quedan montadas para no perder el informe al cambiar de pantalla. */}
          <div hidden={page !== "system"} className="max-w-245"><SystemPage runs={audits} go={go} /></div>
          <div hidden={page !== "changes"} className="max-w-245"><ChangesPage go={go} /></div>
          <div hidden={page !== "offline"} className="max-w-245"><OfflinePage onIsolated={() => reload().catch(fail)} /></div>
        </main>
      </div>
      {hovering && <div className="pointer-events-none fixed inset-0 z-30 grid place-items-center bg-bg/82"><div className="grid justify-items-center gap-2 border-3 border-dashed border-cyan bg-panel px-12 py-8.5"><Icon name="folder" className="size-8" /><b className="text-[18px]">Soltá para analizar</b><small className="text-muted">Archivos o carpetas. No se mueve nada sin tu confirmación.</small></div></div>}
      <Feedback />
    </div>
  );
}

const Stat = ({ label, value }: { label: string; value: string }) => <div className="min-w-32.5 bg-rail px-3 py-2"><b className="block text-[18px] text-cyan">{value}</b><span className="text-[11px] text-muted">{label}</span></div>;
const Mode = ({ icon, title, recommended, onClick, children }: { icon: IconName; title: string; recommended?: boolean; onClick: () => void; children: string }) => (
  <button type="button" onClick={onClick} className="group relative m-[3px] flex flex-col items-start gap-2 bg-panel p-4.5 text-left px-edge hover:bg-raised">
    {recommended && <span className="absolute top-2.5 right-2.5"><Tag tone="green">Recomendado</Tag></span>}
    <Icon name={icon} className="size-8 group-hover:animate-bob" /><b className="text-[15px]">{title}</b><small className="text-[12px] leading-snug text-muted">{children}</small>
  </button>
);
