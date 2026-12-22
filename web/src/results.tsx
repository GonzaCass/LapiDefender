import { useCallback, useEffect, useState } from "react";
import type { Finished, Page } from "./App";
import { baseName, canIsolate, type Detection, type FileInfo, type VtReport } from "./api";
import { invoke } from "./kit/ipc";
import { cn, errText, fmtBytes, num, plural } from "./kit/lib";
import { Box, Btn, confirm, Empty, fail, Muted, Tag, Title, toast, type Tone } from "./ui";

const CONF: Record<string, { tone: Tone; label: string; note: string }> = {
  known: { tone: "red", label: "Malware conocido", note: "Coincide con la huella SHA-256 de un archivo identificado como malicioso." },
  imported: { tone: "amber", label: "Firma adicional", note: "Coincidencia exacta con una base adicional. Seleccioná el archivo si querés aislarlo." },
  archive: { tone: "amber", label: "Malware dentro de un ZIP", note: "Un archivo comprimido trae adentro una muestra conocida." },
  pattern: { tone: "violet", label: "Regla YARA", note: "Encontró un patrón de detección para revisar." },
  review: { tone: "violet", label: "Para revisar", note: "Tiene rasgos sospechosos pero no es una coincidencia exacta. No se borra automáticamente." },
};
const openVt = (sha256: string) => { invoke("OpenVirusTotal", { sha256 }).catch(fail); };

export function ResultsPage({ done, hasKey, go, onIsolated }: { done: Finished | null; hasKey: boolean; go: (p: Page) => void; onIsolated: (paths: string[]) => void }) {
  const dets = done?.result.detections;
  const [selected, setSelected] = useState(new Set<number>());
  // Las firmas importadas por el usuario no vienen marcadas: las decide a mano.
  useEffect(() => { setSelected(new Set((dets ?? []).flatMap((d, i) => (canIsolate(d) && d.confidence !== "imported" && !done!.isolated.includes(d.path) ? [i] : [])))); }, [dets]); // eslint-disable-line
  if (!done || !dets) return <><Title>RESULTADOS</Title><Empty><p>Todavía no hiciste ningún análisis.</p><Btn onClick={() => go("home")}>Ir a analizar</Btn></Empty></>;

  const { result: r, file, isolated } = done;
  const bad = dets.filter(canIsolate).length;
  const pending = dets.some(d => canIsolate(d) && !isolated.includes(d.path));
  const toggle = (i: number) => setSelected(prev => { const next = new Set(prev); if (!next.delete(i)) next.add(i); return next; });
  const isolate = async () => {
    const indices = [...selected];
    if (!indices.length) return toast("Marcá al menos un archivo.", true);
    const items = indices.map(i => dets[i]);
    const ok = await confirm({
      title: "ANTES DE AISLAR", ok: `Aislar ${items.length}`,
      body: <><p>Se van a mover <b>{plural(items.length, "archivo", "archivos")}</b> ({fmtBytes(items.reduce((a, d) => a + d.bytes, 0))}) a la cuarentena. Quedan guardados como datos inertes y los podés restaurar.</p><ul className="grid gap-1">{items.map(d => <li key={d.path} className="bg-rail px-2.5 py-1.5 text-[12px] break-all">{d.path}</li>)}</ul><Muted>Si alguno es un programa que estás usando, cerralo antes.</Muted></>,
    });
    if (!ok) return;
    try {
      const out = await invoke<{ isolated: string[]; failed: { path: string; error: string }[] }>("Isolate", { indices });
      if (out.isolated.length) toast(`${plural(out.isolated.length, "archivo", "archivos")} en cuarentena.`);
      out.failed.forEach(f => toast(`${baseName(f.path)}: ${f.error}`, true));
      setSelected(new Set(indices.filter(i => !out.isolated.includes(dets[i].path))));
      onIsolated(out.isolated);
    } catch (e) { fail(e); }
  };

  return (
    <>
      <Title>RESULTADOS</Title>
      <div className="grid grid-cols-1 gap-3">
        {file && <FileCard key={file.sha256} info={file} dets={dets} hasKey={hasKey} />}
        <Box className="flex flex-wrap items-center gap-5">
          <div><div className={cn("text-[26px] leading-tight font-bold", bad ? "text-red" : "text-green")}>{bad ? plural(bad, "amenaza", "amenazas") : "Sin malware conocido"}</div><span className="text-muted">{r.mode} · {plural(r.counts.scanned, "archivo", "archivos")} en {r.elapsed_seconds.toFixed(1)} s{r.cancelled && " · detenido"}</span></div>
          <span className="ml-auto text-muted">{num(r.counts.skipped)} omitidos · {num(r.counts.errors)} sin acceso · {num(r.counts.limited)} con lectura parcial</span>
        </Box>
        {r.rules_warning && <Box warn>{r.rules_warning}</Box>}
        {!dets.length && !file && <Empty>Nada que aislar.</Empty>}
        {dets.map((d, i) => {
          const conf = CONF[d.confidence] ?? CONF.review;
          const gone = isolated.includes(d.path);
          return (
            <Box key={i} className={cn("grid grid-cols-[24px_1fr_auto] items-start gap-3 px-3.5 py-3", gone && "opacity-50")}>
              <input type="checkbox" className="mt-0.5" aria-label={`Incluir ${baseName(d.path)} en la cuarentena`} title={canIsolate(d) ? "Incluir en la cuarentena" : "Los indicios se revisan a mano"} disabled={!canIsolate(d) || gone} checked={selected.has(i) && !gone} onChange={() => toggle(i)} />
              <div className="min-w-0">
                <div className="mb-0.5 flex flex-wrap items-center gap-2 font-bold"><Tag tone={conf.tone}>{conf.label}</Tag><span className="break-all">{baseName(d.path)}</span>{gone && <Tag tone="green">Aislado</Tag>}</div>
                <Muted className="break-all">{d.path}</Muted>
                <div className="mt-1.5 flex flex-wrap gap-1.5">{d.labels.map((l, k) => <Tag key={k} tone="gray">{l}</Tag>)}</div>
                <Muted className="mt-1.5 text-[11.5px]">{conf.note}</Muted>
              </div>
              <div className="grid justify-items-end gap-2 text-[12px] text-muted">{fmtBytes(d.bytes)}<Btn small kind="ghost" onClick={() => openVt(d.sha256)}>VirusTotal</Btn></div>
            </Box>
          );
        })}
        {pending && <div className="flex justify-end"><Btn kind="danger" disabled={!selected.size} onClick={isolate}>Poner en cuarentena</Btn></div>}
      </div>
    </>
  );
}

function FileCard({ info, dets, hasKey }: { info: FileInfo; dets: Detection[]; hasKey: boolean }) {
  const [vt, setVt] = useState<VtReport | string | null>(null);
  const lookup = useCallback(async () => { setVt(null); try { setVt(await invoke<VtReport>("VirusTotalLookup", { sha256: info.sha256 })); } catch (e) { setVt(errText(e)); } }, [info.sha256]);
  useEffect(() => { if (hasKey) lookup(); }, [hasKey, lookup]);

  let border = "border-line";
  let text = "Consultando VirusTotal…";
  let detail = "";
  if (!hasKey) text = "Para ver acá cuántos antivirus lo detectan, cargá tu clave gratuita de VirusTotal en Ajustes. O abrí el informe en el navegador.";
  else if (typeof vt === "string") { border = "border-amber"; text = vt; }
  else if (vt && !vt.found) { text = "VirusTotal nunca vio este archivo."; detail = "No hay informes previos con esta huella. Si desconfiás, podés subirlo vos desde la página de VirusTotal."; }
  else if (vt) {
    const flagged = vt.malicious + vt.suspicious;
    border = vt.malicious >= 3 ? "border-red" : flagged ? "border-amber" : "border-green";
    text = flagged ? `${vt.malicious} de ${vt.engines} antivirus lo marcan como malicioso${vt.suspicious ? ` y ${vt.suspicious} como sospechoso` : ""}.` : `Ninguno de ${vt.engines} antivirus lo detecta.`;
    detail = [vt.label && `Clasificación: ${vt.label}`, vt.last_analysis && `Último análisis: ${new Date(vt.last_analysis * 1000).toLocaleDateString("es-AR")}`].filter(Boolean).join(" · ");
  }
  return (
    <Box className="grid gap-2.5">
      <div className="flex flex-wrap items-center gap-2.5"><b className="text-[15px] break-all">{info.name || info.path}</b><Tag tone={dets.some(canIsolate) ? "red" : dets.length ? "violet" : "green"}>{dets.some(canIsolate) ? "Malware conocido" : dets.length ? "Para revisar" : "Sin coincidencias"}</Tag>{info.signed && <Tag tone="green">Firma digital válida</Tag>}</div>
      <Muted className="break-all">{info.path} · {fmtBytes(info.bytes)}</Muted>
      <div className="flex flex-wrap items-center gap-2.5 text-[12px]"><span className="text-muted">SHA-256</span><code className="min-w-0 break-all text-cyan select-text">{info.sha256}</code><Btn small kind="ghost" onClick={() => navigator.clipboard.writeText(info.sha256).then(() => toast("Huella copiada."), fail)}>Copiar</Btn></div>
      <div className={cn("border-l-4 bg-raised px-3 py-2.5", border)} aria-live="polite">{text}{detail && <small className="mt-0.5 block text-[11.5px] text-muted">{detail}</small>}</div>
      <div className="flex flex-wrap gap-2.5"><Btn small onClick={() => openVt(info.sha256)}>Ver en VirusTotal</Btn>{hasKey && <Btn small kind="ghost" onClick={lookup}>Consultar de nuevo</Btn>}</div>
      <Muted className="text-[11.5px]">A VirusTotal solo se envía la huella SHA-256, nunca el archivo.</Muted>
    </Box>
  );
}
