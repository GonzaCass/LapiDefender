import { useCallback, useEffect, useState, type Dispatch, type ReactNode, type SetStateAction } from "react";
import type { Page } from "./App";
import { baseName, type Change, type Comparison, type Finding, type OfflineReport, type Overview, type Repairs, type Snapshot, type Source, type VaultRow } from "./api";
import { invoke } from "./kit/ipc";
import { cn, errText, num, plural } from "./kit/lib";
import { Icon } from "./pixel";
import { Bar, Box, Btn, confirm, Empty, fail, Loading, Muted, Row, Tag, Title, toast, Toggle, type Tone } from "./ui";

const link = (key: string) => { invoke("OpenLink", { key }).catch(fail); };
const when = (t: string | number) => new Date(t).toLocaleString("es-AR", { hour12: false });

// ---------------------------------------------------------------- Win+R y sistema
const LEVEL: Record<string, [Tone, string]> = { detection: ["red", "Detección"], action: ["amber", "Acción de seguridad"], review: ["violet", "Revisar"], info: ["gray", "Info"] };
const FindingRow = ({ f }: { f: Finding }) => {
  const [tone, label] = LEVEL[f.level] ?? LEVEL.review;
  return <div className="mt-2 bg-rail px-2.5 py-2 text-[12px]"><div className="mb-1 break-all select-text"><Tag tone={tone}>{label}</Tag> {f.reference}{f.time && <span className="text-muted"> · {when(f.time)}</span>}</div>{f.signals.map((s, i) => <Muted key={i}>▸ {s}</Muted>)}</div>;
};
/** Los avisos informativos (frecuentes en apps legítimas) van plegados para no tapar lo importante. */
const SourceBox = ({ s }: { s: Source }) => {
  const main = s.findings.filter(f => f.level !== "info");
  const info = s.findings.filter(f => f.level === "info");
  return (
    <Box className="px-4 py-3">
      <div className="flex items-center gap-2.5"><b className="flex-1">{s.name}</b>{main.length ? <Tag tone="red">{num(main.length)} para revisar</Tag> : info.length ? <Tag tone="gray">{plural(info.length, "informativo", "informativos")}</Tag> : s.complete && <Tag tone="green">OK</Tag>}{!s.complete && <Tag tone="amber">Lectura parcial</Tag>}</div>
      {s.status && <Muted className="mt-1">{s.status}</Muted>}
      {main.map((f, i) => <FindingRow key={i} f={f} />)}
      {info.length > 0 && <details className="mt-2 fold"><summary className="bg-rail px-2.5 py-1.5 text-[12px] text-muted">{plural(info.length, "aviso informativo", "avisos informativos")} (no indican infección por sí solos)</summary>{info.map((f, i) => <FindingRow key={i} f={f} />)}</details>}
    </Box>
  );
};

export function SystemPage({ runs, go }: { runs: number; go: (p: Page) => void }) {
  const [audit, setAudit] = useState<Source[] | null>(null);
  const [integrity, setIntegrity] = useState<Source[] | null>(null);
  const [busy, setBusy] = useState<"audit" | "integrity" | null>(null);
  const run = useCallback(async (what: "audit" | "integrity") => {
    setBusy(what); (what === "audit" ? setAudit : setIntegrity)(null);
    try { const { sources } = await invoke<{ sources: Source[] }>(what === "audit" ? "Audit" : "Integrity"); (what === "audit" ? setAudit : setIntegrity)(sources); } catch (e) { fail(e); } finally { setBusy(null); }
  }, []);
  useEffect(() => { if (runs) run("audit"); }, [runs, run]);
  const signals = audit?.reduce((a, s) => a + s.findings.filter(f => f.level !== "info").length, 0) ?? 0;
  const mru = audit?.find(s => s.name === "Historial Win+R")?.findings.length;
  return (
    <div className="grid gap-3.5">
      <Title>WIN+R Y SISTEMA</Title>
      <Box className="-mt-3.5 space-y-2">
        <p><b>Cómo funciona la trampa:</b> una página falsa (captcha, error de Chrome, «arreglá tu cámara») te copia un comando y te pide <kbd>Win</kbd> + <kbd>R</kbd>, <kbd>Ctrl</kbd> + <kbd>V</kbd> y <kbd>Enter</kbd>. Ese comando baja un programa que roba contraseñas guardadas, cookies y sesiones abiertas, y suele dejarse programado para volver a arrancar.</p>
        <p>Esta revisión no borra nada. Te muestra dónde encontró señales de ese tipo de comando.</p>
        <Btn disabled={!!busy} onClick={() => run("audit")}>{busy === "audit" ? "Revisando…" : audit ? "Revisar de nuevo" : "Revisar el sistema"}</Btn>
      </Box>
      {busy === "audit" && <Box><Bar /></Box>}
      {audit && (signals ? <Box warn><b>Se encontraron {plural(signals, "señal", "señales")}.</b> Revisá cada una. Lo que se puede quitar está en <button type="button" className="text-cyan underline" onClick={() => go("repair")}>Reparaciones</button>. {!!mru && <>Hay comandos sospechosos en el historial de Win+R: si los pegaste vos desde una página, seguí la guía <button type="button" className="text-cyan underline" onClick={() => go("stolen")}>¿Me robaron?</button></>}</Box>
        : <Box className="font-bold text-green">No se encontraron señales de ClickFix ni persistencia sospechosa.</Box>)}
      {audit?.map(s => <SourceBox key={s.name} s={s} />)}
      <Box className="space-y-2"><p><b>Memoria y controladores.</b> Revisa regiones de código en procesos accesibles y archivos de controladores. Los resultados indican señales para investigar.</p><Btn kind="ghost" disabled={!!busy} onClick={() => run("integrity")}>Revisar memoria y controladores</Btn></Box>
      {busy === "integrity" && <Loading>Revisando memoria y archivos de controladores…</Loading>}
      {integrity?.map(s => <SourceBox key={s.name} s={s} />)}
    </div>
  );
}

// ---------------------------------------------------------------- Reparaciones
const Line = ({ title, detail, children }: { title: string; detail: ReactNode; children?: ReactNode }) => <Box className="flex items-center gap-3 px-3.5 py-3"><div className="min-w-0 flex-1"><b className="break-words">{title}</b><Muted className="break-words">{detail}</Muted></div>{children}</Box>;

export function RepairPage() {
  const [data, setData] = useState<Repairs | null>(null);
  const [busy, setBusy] = useState(true);
  const load = useCallback(async () => { setBusy(true); try { setData(await invoke("RepairList")); } catch (e) { fail(e); } finally { setBusy(false); } }, []);
  useEffect(() => { load(); }, [load]);
  const apply = async (id: string, title: string, undo: boolean) => {
    const ok = await confirm({ title: undo ? "DESHACER CAMBIO" : "APLICAR REPARACION", ok: undo ? "Deshacer" : "Aplicar", body: <><p>{title}</p><p>{undo ? "Restaurá la entrada solo si sabés que es legítima." : "Se guardará el estado anterior. Podés recuperarlo desde Respaldos."}</p></> });
    if (!ok) return;
    setBusy(true);
    try { await invoke(undo ? "UndoRepair" : "ApplyRepair", { id }); toast(undo ? "Cambio restaurado." : "Reparación aplicada."); } catch (e) { fail(e); }
    await load();
  };
  return (
    <div className="grid grid-cols-1 gap-3">
      <Title>REPARACIONES</Title>
      <Box className="-mt-3 space-y-2">
        <p>Revisá las políticas de Chrome, Edge y Brave antes de retirarlas. Conservá las que reconozcas, incluidas las del trabajo. Los cambios se guardan con respaldo.</p>
        <p>También aparecen los programas de inicio, tareas y servicios que apuntan a un archivo en cuarentena o tienen un comando sospechoso. Que aparezcan no prueba que sean malos: quitá solo lo que no reconozcas. Para lo que es de todo el equipo, abrí LapiDefender como administrador.</p>
        <Btn disabled={busy} onClick={load}>Actualizar lista</Btn>
      </Box>
      {busy && !data && <Loading>Buscando reparaciones posibles…</Loading>}
      {data?.choices.map(c => <Line key={c.id} title={c.title} detail={c.detail}><Btn small kind="ghost" disabled={busy} onClick={() => apply(c.id, c.title, false)}>Aplicar</Btn></Line>)}
      {data && !data.choices.length && <Empty>No hay nada para reparar: el navegador, el proxy y el inicio están en orden.</Empty>}
      {!!data?.backups.length && <h2 className="mt-3 text-[12px] font-bold tracking-widest text-muted uppercase">Respaldos</h2>}
      {data?.backups.map(b => <Line key={b.id} title={b.title} detail={b.status}>{b.can_undo && <Btn small kind="ghost" disabled={busy} onClick={() => apply(b.id, b.title, true)}>Deshacer</Btn>}</Line>)}
    </div>
  );
}

// ---------------------------------------------------------------- Antes y después
const KINDS: Record<Change["kind"], [Tone, string]> = { added: ["amber", "Nuevo"], changed: ["violet", "Cambió"], removed: ["gray", "Ya no está"] };
const ChangeRow = ({ c }: { c: Change }) => (
  <div className="mt-2 bg-rail px-2.5 py-2 text-[12px]">
    <div className="break-words select-text"><Tag tone={KINDS[c.kind][0]}>{KINDS[c.kind][1]}</Tag> {!!c.signals.length && <Tag tone="red">Sospechoso</Tag>} <b>{c.name}</b></div>
    {c.kind === "changed" && <Muted className="mt-1 break-all select-text">Antes: {c.before || "(vacío)"}</Muted>}
    {(c.after ?? c.before) && <Muted className="mt-1 break-all select-text">{c.kind === "changed" ? "Ahora: " : ""}{c.after ?? c.before}</Muted>}
    {c.signals.map((s, i) => <Muted key={i} className="text-red">▸ {s}</Muted>)}
  </div>
);

export function ChangesPage({ go }: { go: (p: Page) => void }) {
  const [shots, setShots] = useState<Snapshot[] | null>(null);
  const [result, setResult] = useState<Comparison | null>(null);
  const [busy, setBusy] = useState<"take" | "compare" | null>(null);
  const load = useCallback(() => invoke<Snapshot[]>("SnapshotList").then(setShots).catch(fail), []);
  // La primera vez que se abre el programa se guarda una foto sola, para tener con qué comparar.
  useEffect(() => { invoke<Snapshot | null>("SnapshotFirst").then(s => { if (s) toast("Se guardó la primera foto del sistema. Está en Antes y después."); }).catch(fail).finally(load); }, [load]);
  const take = async () => {
    setBusy("take");
    try { await invoke("SnapshotTake"); toast("Foto guardada."); await load(); } catch (e) { fail(e); } finally { setBusy(null); }
  };
  const compare = async (id: string) => {
    setBusy("compare"); setResult(null);
    try { setResult(await invoke<Comparison>("SnapshotCompare", { id })); } catch (e) { fail(e); } finally { setBusy(null); }
  };
  const remove = async (s: Snapshot) => {
    if (!await confirm({ title: "BORRAR FOTO", ok: "Borrar", body: <><p>Foto del {when(s.taken)}.</p><p>No vas a poder comparar contra ese momento.</p></> })) return;
    try { await invoke("SnapshotDelete", { id: s.id }); setResult(null); } catch (e) { fail(e); }
    await load();
  };
  const all = result?.groups.flatMap(g => g.changes) ?? [];
  const suspicious = all.filter(c => c.signals.length).length;
  return (
    <div className="grid grid-cols-1 gap-3">
      <Title>ANTES Y DESPUES</Title>
      <Box className="-mt-3 space-y-2">
        <p>LapiDefender guarda una foto del sistema la primera vez que lo abrís, y podés sacar más cuando la PC anda bien. Si después algo falla o caés en una trampa, comparala y vas a ver <b>qué se agregó, qué cambió y qué desapareció</b>.</p>
        <Muted>Guarda una lista de lo que arranca solo, tareas, servicios, programas, extensiones, red y protección. No copia tus archivos y no sale de esta PC. Si la PC ya estaba infectada al sacar la foto, eso no va a figurar como cambio.</Muted>
        <Btn disabled={!!busy} onClick={take}>{busy === "take" ? "Sacando foto…" : "Sacar foto ahora"}</Btn>
      </Box>
      {shots && !shots.length && <Empty>Todavía no hay fotos. Sacá la primera ahora, que es cuando sirve.</Empty>}
      {shots?.map(s => <Line key={s.id} title={`Foto del ${when(s.taken)}`} detail={`${s.automatic ? "Primera foto, automática · " : ""}${num(s.items)} elementos${s.admin ? "" : " · sin permisos de administrador"}`}><Btn small disabled={!!busy} onClick={() => compare(s.id)}>Comparar con ahora</Btn><Btn small kind="ghost" disabled={!!busy} onClick={() => remove(s)}>Borrar</Btn></Line>)}
      {busy === "compare" && <Loading>Comparando con el sistema actual…</Loading>}
      {result && (all.length ? <Box warn={!!suspicious}><b>{plural(all.length, "cambio", "cambios")} desde el {when(result.from)}{suspicious ? `, ${plural(suspicious, "sospechoso", "sospechosos")}` : ""}.</b> Las actualizaciones y lo que instalaste también aparecen: buscá lo que no reconozcas. Lo que se puede quitar está en <button type="button" className="text-cyan underline" onClick={() => go("repair")}>Reparaciones</button>.</Box>
        : result.groups.some(g => g.note) ? <Box warn className="font-bold">No se encontraron cambios desde el {when(result.from)}, pero hubo partes que no se pudieron comparar.</Box>
        : <Box className="font-bold text-green">No se encontraron cambios desde el {when(result.from)}.</Box>)}
      {result?.groups.filter(g => g.changes.length || g.note).map(g => <Box key={g.name} className="px-4 py-3"><div className="flex items-center gap-2.5"><b className="flex-1">{g.name}</b>{!!g.changes.length && <Tag tone="violet">{plural(g.changes.length, "cambio", "cambios")}</Tag>}</div>{g.note && <Muted className="mt-1 text-amber">{g.note}</Muted>}{g.changes.map(c => <ChangeRow key={c.kind + c.name} c={c} />)}</Box>)}
    </div>
  );
}

// ---------------------------------------------------------------- Recuperación
export function OfflinePage({ onIsolated }: { onIsolated: () => void }) {
  const [data, setData] = useState<OfflineReport | string | null>(null);
  const [busy, setBusy] = useState(false);
  const [states, setStates] = useState<Record<string, "busy" | "done" | "stale">>({});
  const inspect = async (mode: string) => {
    setBusy(true);
    try {
      const { path } = await invoke<{ path: string | null }>("PickPath", { folder: true });
      if (!path) return;
      setData(null); setStates({});
      setData(await invoke<OfflineReport>("OfflineInspect", { mode, path }));
    } catch (e) { setData(errText(e)); } finally { setBusy(false); }
  };
  const isolate = async (id: string, path: string) => {
    if (!(await confirm({ title: "AISLAR ARCHIVO", ok: "Aislar", body: <><p className="break-all">{path}</p><p>Se verificará la huella y se guardará una copia en Cuarentena.</p></> }))) return;
    setStates(s => ({ ...s, [id]: "busy" }));
    try { await invoke("OfflineIsolate", { id }); setStates(s => ({ ...s, [id]: "done" })); toast("Archivo en cuarentena."); onIsolated(); } catch (e) { setStates(s => ({ ...s, [id]: "stale" })); fail(e); }
  };
  return (
    <div className="grid grid-cols-1 gap-3" aria-live="polite">
      <Title>RECUPERACION</Title>
      <Box className="-mt-3 space-y-2">
        <p>Desde un Windows de confianza, elegí otra instalación ya montada. LapiDefender revisa controladores, referencias en SYSTEM y archivos temporales.</p>
        <p>Para revisar el arranque, elegí el volumen EFI montado. Los archivos de arranque y controladores registrados son de solo lectura.</p>
        <div className="flex flex-wrap gap-2.5"><Btn disabled={busy} onClick={() => inspect("windows")}>Elegir Windows montado</Btn><Btn kind="ghost" disabled={busy} onClick={() => inspect("efi")}>Elegir volumen EFI</Btn></div>
      </Box>
      {busy && !data && <Loading>Revisando el volumen montado…</Loading>}
      {typeof data === "string" && <Empty>{data}</Empty>}
      {data && typeof data !== "string" && <>
        <Box><b>{data.report.mode}</b><div className="text-[12px] break-all">{data.report.root}</div><p className="my-1.5">{num(data.report.scanned)} archivos examinados · {num(data.report.skipped)} omitidos · <b>{plural(data.report.findings.length, "coincidencia", "coincidencias")}</b></p>{data.report.coverage.map((c, i) => <Muted key={i}>{c}</Muted>)}</Box>
        {data.report.findings.map(({ detection, references, detail }, i) => {
          const id = data.approvals[i];
          return <Box key={i} className="flex items-center gap-3 px-3.5 py-3"><div className="min-w-0 flex-1"><b>{detection.labels.join(" · ")}</b><div className="text-[12px] break-all">{detection.path}</div><Muted>{detail}</Muted>{references.map((r, k) => <Muted key={k}>{r}</Muted>)}</div>
            {id && (states[id] === "done" ? <Tag tone="green">Aislado</Tag> : <Btn small kind="danger" disabled={!!states[id]} onClick={() => isolate(id, detection.path)}>{states[id] === "stale" ? "Volvé a analizar" : "Aislar"}</Btn>)}</Box>;
        })}
      </>}
    </div>
  );
}

// ---------------------------------------------------------------- Cuarentena
export function VaultPage({ onChange }: { onChange: () => void }) {
  const [rows, setRows] = useState<VaultRow[] | null>(null);
  const load = useCallback(() => { invoke<VaultRow[]>("VaultList").then(setRows).catch(e => { fail(e); setRows([]); }); }, []);
  useEffect(load, [load]);
  const restore = async (id: string) => {
    if (!(await confirm({ title: "RESTAURAR", ok: "Restaurar", body: <p>El archivo vuelve a su ubicación original y <b>podrá ejecutarse de nuevo</b>. Hacelo solo si estás seguro de que es legítimo.</p> }))) return;
    try { await invoke("Restore", { id }); toast("Archivo restaurado."); } catch (e) { fail(e); }
    load(); onChange();
  };
  return (
    <div className="grid grid-cols-1 gap-3">
      <Title>CUARENTENA</Title>
      <Box className="-mt-3 space-y-2"><p>Los archivos aislados se guardan como datos inertes (no pueden ejecutarse). Si algo resultó ser legítimo, lo podés restaurar a su lugar.</p><Btn kind="ghost" onClick={() => invoke("OpenVault").catch(fail)}>Abrir carpeta</Btn></Box>
      {!rows ? <Loading>Leyendo la cuarentena…</Loading> : !rows.length && <Empty>La cuarentena está vacía.</Empty>}
      {rows?.map(({ entry, originalExists }) => (
        <Box key={entry.id} className="grid grid-cols-[24px_1fr_auto] items-start gap-3 px-3.5 py-3">
          <Icon name="box" className="size-5" />
          <div className="min-w-0"><b className="break-all">{baseName(entry.detection.path)}</b><Muted className="break-all">{entry.detection.path}</Muted><div className="mt-1.5 flex flex-wrap gap-1.5">{entry.detection.labels.map((l, i) => <Tag key={i} tone="gray">{l}</Tag>)}</div></div>
          <div className="grid justify-items-end gap-1 text-[12px] text-muted">{new Date(entry.recorded).toLocaleString("es-AR", { dateStyle: "short", timeStyle: "short" })}<Btn small kind="ghost" disabled={originalExists} title={originalExists ? "Ya hay un archivo en esa ubicación" : undefined} onClick={() => restore(entry.id)}>Restaurar</Btn></div>
        </Box>
      ))}
    </div>
  );
}

// ---------------------------------------------------------------- ¿Me robaron?
export function StolenPage({ go }: { go: (p: Page) => void }) {
  const [saved, setSaved] = useState<Record<string, boolean>>(() => JSON.parse(localStorage.getItem("ld.steps") || "{}"));
  const toggle = (id: string) => setSaved(prev => { const next = { ...prev, [id]: !prev[id] }; localStorage.setItem("ld.steps", JSON.stringify(next)); return next; });
  const steps: [string, ReactNode, ReactNode?][] = [
    ["mail", <><b>Cambiá la contraseña del mail principal</b> (con el que recuperás todo lo demás).</>],
    ["sessions", <><b>Cerrá todas las sesiones abiertas</b> en cada cuenta importante:</>, ["Google", "Microsoft", "Instagram", "Facebook", "Steam", "Discord"].map(n => <Btn key={n} small onClick={() => link(n.toLowerCase())}>{n}</Btn>)],
    ["2fa", <><b>Activá la verificación en dos pasos</b> con una app o llave, no por SMS si podés.</>],
    ["saved", <><b>Cambiá todas las contraseñas que estaban guardadas en Chrome, Edge o Brave.</b> Estaban a la vista del programa.</>],
    ["bank", <><b>Avisá al banco</b> si tenías tarjetas guardadas o el home banking abierto, y revisá los últimos movimientos.</>],
    ["recovery", <><b>Revisá que no te hayan cambiado</b> el mail o el teléfono de recuperación de cada cuenta.</>],
    ["pwned", <>Fijate si tu mail aparece en filtraciones conocidas.</>, <Btn small onClick={() => link("pwned")}>Have I Been Pwned</Btn>],
    ["pc", <><b>En esta PC:</b> corré el análisis rápido y la revisión de Win+R. Si aparece algo grave, lo más seguro es formatear (LapiFormateo te guía).</>, <><Btn small onClick={() => go("home")}>Análisis rápido</Btn><Btn small onClick={() => go("system")}>Revisar Win+R</Btn></>],
  ];
  return (
    <>
      <Title>ME ROBARON LA CUENTA</Title>
      <Box warn><b>Si pegaste un comando en Win+R, asumí que se llevaron las contraseñas y sesiones guardadas en el navegador.</b> Limpiar la PC no alcanza: las cookies robadas siguen sirviendo hasta que cierres esas sesiones. Hacé estos pasos <b>desde el celular u otra PC limpia</b>.</Box>
      <ol className="my-4 grid gap-2.5">
        {steps.map(([id, text, actions], i) => (
          <li key={id} className="flex gap-3 bg-panel px-3 py-2.5">
            <span className={cn("grid size-7 shrink-0 place-items-center font-bold text-white", saved[id] ? "bg-good" : "bg-violet")}>{saved[id] ? "✓" : i + 1}</span>
            <div><label className="flex gap-2.5 pt-1"><input type="checkbox" className="mt-0.5 accent-green" checked={!!saved[id]} onChange={() => toggle(id)} /><span className={cn(saved[id] && "text-muted line-through decoration-line")}>{text}</span></label>{actions && <div className="mt-2 ml-6 flex flex-wrap gap-1">{actions}</div>}</div>
          </li>
        ))}
      </ol>
      <Muted>Lo que tildás queda guardado en esta PC para que sigas después. <button type="button" className="text-cyan underline" onClick={() => link("clickfix")}>Leer más sobre ClickFix (Microsoft)</button></Muted>
    </>
  );
}

// ---------------------------------------------------------------- Ajustes
export function AboutPage({ o, reload, setOverview, updateText, checkUpdate }: { o: Overview; reload: () => Promise<void>; setOverview: Dispatch<SetStateAction<Overview | null>>; updateText: string; checkUpdate: () => void }) {
  const [key, setKey] = useState("");
  const [importing, setImporting] = useState(false);
  const base = (n: number | null) => (n == null ? "Base no disponible" : num(n));
  const run = async (action: () => Promise<string | null>) => { try { const message = await action(); await reload(); if (message) toast(message); } catch (e) { fail(e); } };
  const adminPrompt = async (enabled: boolean) => {
    try { const r = await invoke<{ adminPrompt: boolean }>("SetAdminPrompt", { enabled }); setOverview(v => v && { ...v, adminPrompt: r.adminPrompt }); toast(r.adminPrompt ? "Al abrir, LapiDefender va a pedir permisos de administrador." : "LapiDefender va a abrir sin pedir permisos."); } catch (e) { fail(e); }
  };
  const contextMenu = async (enabled: boolean) => {
    try { const r = await invoke<{ contextMenu: boolean }>("SetContextMenu", { enabled }); setOverview(v => v && { ...v, contextMenu: r.contextMenu }); toast(r.contextMenu ? "Listo: clic derecho → Analizar con LapiDefender." : "Se quitó del clic derecho."); } catch (e) { fail(e); }
  };
  const importSignatures = async () => {
    if (!(await confirm({ title: "IMPORTAR FIRMAS", ok: "Elegir archivo", body: <p>Elegí una base .hsb de una fuente confiable. La importación reemplaza la base local anterior y conserva las firmas incluidas.</p> }))) return;
    await run(async () => { const { count } = await invoke<{ count: number | null }>("ImportSignatures"); return count === null ? null : `${num(count)} firmas importadas.`; });
  };
  const importRules = async () => { setImporting(true); await run(async () => { const { count } = await invoke<{ count: number | null }>("ImportRules"); return count === null ? null : `${num(count)} reglas YARA importadas.`; }); setImporting(false); };
  const clearRules = async () => { if (await confirm({ title: "QUITAR REGLAS LOCALES", ok: "Quitar", body: <p>Se quitará de LapiDefender el archivo de reglas YARA que importaste.</p> })) await run(async () => { await invoke("ClearRules"); return "Reglas locales quitadas."; }); };
  const saveKey = () => { if (!key.trim()) return toast("Pegá tu clave de VirusTotal.", true); run(async () => { await invoke("SetVirusTotalKey", { key: key.trim() }); setKey(""); return "Clave guardada."; }); };
  const a = o.automatic;
  return (
    <div className="grid gap-3.5">
      <Title>AJUSTES</Title>
      <Box className="-mt-3.5">
        <Row label="Versión">v{o.version}</Row>
        <Row label="Firmas SHA-256 activas">{num(o.hashes + a.additional_hashes)}</Row>
        <Row label="Reglas YARA activas">{num(o.bundledRules)}</Row>
        <Row label="Definiciones automáticas">{a.updating ? "Comprobando actualizaciones…" : a.last_check ? `Actualizadas el ${when(a.last_check)}` : "Base incluida activa"}</Row>
        <Row label="Permisos">{o.admin ? "Administrador" : "Usuario estándar"}</Row>
        <Toggle title="Pedir permisos de administrador al abrir" detail="Recomendado: así se revisan carpetas del sistema, tareas de todos los usuarios y eventos de seguridad." checked={o.adminPrompt} onChange={adminPrompt} />
        <Toggle title="Mostrar «Analizar con LapiDefender» en el clic derecho" detail="En Windows 11 aparece en «Mostrar más opciones». Analiza el archivo o la carpeta sin pedir permisos." checked={o.contextMenu} onChange={contextMenu} />
        <div className="mt-3 flex flex-wrap items-center gap-2.5"><Btn onClick={checkUpdate}>Buscar actualización</Btn><Btn kind="ghost" onClick={() => link("repo")}>Ver en GitHub</Btn><Muted aria-live="polite">{updateText}</Muted></div>
      </Box>
      <Box><details className="fold"><summary className="font-bold">VirusTotal</summary>
        <Muted className="my-2">En la ficha de cada archivo, «Ver en VirusTotal» abre el informe en el navegador. Para ver el resultado dentro de LapiDefender, pegá acá tu clave de API gratuita (está en tu perfil de virustotal.com, en «API key»). Solo se envía la huella SHA-256, nunca el archivo.</Muted>
        <Row label="Clave de API">{o.vtKey ? "Guardada (cifrada con tu cuenta de Windows)" : "Sin cargar"}</Row>
        <div className="mt-2.5 flex items-center gap-2.5">
          <input type="password" aria-label="Clave de API de VirusTotal" placeholder="Pegá tu clave de 64 caracteres" autoComplete="off" spellCheck={false} value={key} onChange={e => setKey(e.target.value)} className="min-w-0 flex-1 border-2 border-line bg-bg px-2.5 py-2 text-[12px] placeholder:text-muted focus:border-cyan focus:outline-none" />
          <Btn onClick={saveKey}>Guardar</Btn>{o.vtKey && <Btn kind="ghost" onClick={() => run(async () => { await invoke("SetVirusTotalKey", { key: null }); return "Clave quitada."; })}>Quitar</Btn>}
        </div>
      </details></Box>
      <Box><details className="fold"><summary className="font-bold">Firmas y reglas propias</summary>
        <Row label="Firmas locales">{base(o.importedHashes)}</Row><Row label="Reglas YARA locales">{base(o.localRules)}</Row>
        <div className="mt-3 flex flex-wrap gap-2.5"><Btn kind="ghost" onClick={importSignatures}>Importar firmas .hsb</Btn><Btn kind="ghost" disabled={importing} onClick={importRules}>Importar reglas YARA</Btn>{o.localRules !== 0 && <Btn kind="ghost" onClick={clearRules}>Quitar reglas locales</Btn>}</div>
      </details></Box>
      <Muted>Las firmas de ESET Research se actualizan automáticamente y las reglas YARA incluidas se cargan al analizar. Si no hay conexión, LapiDefender usa las definiciones que ya tiene.</Muted>
    </div>
  );
}
