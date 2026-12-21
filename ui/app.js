"use strict";
// LapiDefender — interfaz retrobit. Habla con Rust por window.ipc (ver src/gui.rs).

// ---------------------------------------------------------------- IPC
let nextId = 1;
const pending = new Map();
function invoke(cmd, payload) {
  return new Promise((resolve, reject) => {
    const id = nextId++;
    pending.set(id, { resolve, reject });
    const msg = payload === undefined ? { id, cmd } : { id, cmd, payload };
    window.ipc.postMessage(JSON.stringify(msg));
  });
}
window.__reply = reply => {
  const p = pending.get(reply.id);
  if (!p) return;
  pending.delete(reply.id);
  reply.ok ? p.resolve(reply.data) : p.reject(new Error(reply.error || "Error"));
};
const $ = id => document.getElementById(id);
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fmtBytes = n => n >= 1 << 20 ? (n / (1 << 20)).toFixed(1) + " MB" : n >= 1024 ? (n / 1024).toFixed(0) + " KB" : n + " B";

function toast(text, kind = "ok") {
  const el = document.createElement("div");
  el.className = "toast box " + kind;
  el.textContent = text;
  $("toasts").appendChild(el);
  setTimeout(() => el.remove(), 4200);
}

// ---------------------------------------------------------------- Ventana sin marco
(() => {
  const send = c => window.ipc.postMessage("win:" + c);
  document.addEventListener("mousedown", ev => {
    if (ev.button !== 0) return;
    const edge = ev.target.closest("[data-edge]");
    if (edge) { ev.preventDefault(); send(edge.dataset.edge); return; }
    if (ev.target.closest("button, input, a, label, .chip") || !ev.target.closest("[data-drag]")) return;
    send(ev.detail === 2 ? "max" : "drag");
  });
  document.addEventListener("click", ev => {
    const b = ev.target.closest("[data-win]");
    if (b) send(b.dataset.win);
  });
  window.__winState = max => document.documentElement.classList.toggle("is-maximized", !!max);
})();

// ---------------------------------------------------------------- Fuente de mapa de bits 5×7
const GLYPHS = {
  A: [14, 17, 17, 31, 17, 17, 17], B: [30, 17, 17, 30, 17, 17, 30], C: [14, 17, 16, 16, 16, 17, 14],
  D: [30, 17, 17, 17, 17, 17, 30], E: [31, 16, 16, 30, 16, 16, 31], F: [31, 16, 16, 30, 16, 16, 16],
  G: [14, 17, 16, 23, 17, 17, 15], H: [17, 17, 17, 31, 17, 17, 17], I: [14, 4, 4, 4, 4, 4, 14],
  J: [7, 2, 2, 2, 2, 18, 12], K: [17, 18, 20, 24, 20, 18, 17], L: [16, 16, 16, 16, 16, 16, 31],
  M: [17, 27, 21, 21, 17, 17, 17], N: [17, 17, 25, 21, 19, 17, 17], O: [14, 17, 17, 17, 17, 17, 14],
  P: [30, 17, 17, 30, 16, 16, 16], Q: [14, 17, 17, 17, 21, 18, 13], R: [30, 17, 17, 30, 20, 18, 17],
  S: [15, 16, 16, 14, 1, 1, 30], T: [31, 4, 4, 4, 4, 4, 4], U: [17, 17, 17, 17, 17, 17, 14],
  V: [17, 17, 17, 17, 17, 10, 4], W: [17, 17, 17, 21, 21, 21, 10], X: [17, 17, 10, 4, 10, 17, 17],
  Y: [17, 17, 10, 4, 4, 4, 4], Z: [31, 1, 2, 4, 8, 16, 31], "Ñ": [14, 0, 17, 25, 21, 19, 17],
  0: [14, 17, 19, 21, 25, 17, 14], 1: [4, 12, 4, 4, 4, 4, 14], 2: [14, 17, 1, 2, 4, 8, 31],
  3: [31, 2, 4, 2, 1, 17, 14], 4: [2, 6, 10, 18, 31, 2, 2], 5: [31, 16, 30, 1, 1, 17, 14],
  6: [6, 8, 16, 30, 17, 17, 14], 7: [31, 1, 2, 4, 8, 8, 8], 8: [14, 17, 17, 14, 17, 17, 14],
  9: [14, 17, 17, 15, 1, 2, 12], " ": [0, 0, 0, 0, 0, 0, 0], "!": [4, 4, 4, 4, 4, 0, 4],
  "?": [14, 17, 1, 2, 4, 0, 4], ".": [0, 0, 0, 0, 0, 12, 12], ",": [0, 0, 0, 0, 12, 4, 8],
  ":": [0, 12, 12, 0, 12, 12, 0], "-": [0, 0, 0, 31, 0, 0, 0], "+": [0, 4, 4, 31, 4, 4, 0],
  "/": [1, 1, 2, 4, 8, 16, 16], "(": [2, 4, 8, 8, 8, 4, 2], ")": [8, 4, 2, 2, 2, 4, 8],
  "%": [24, 25, 2, 4, 8, 19, 3], "¿": [4, 0, 4, 8, 16, 17, 14], "¡": [4, 0, 4, 4, 4, 4, 4],
};
const PLAIN = { "Á": "A", "É": "E", "Í": "I", "Ó": "O", "Ú": "U", "Ü": "U" };

function pixelText(text, size = 3, color = "currentColor") {
  const chars = [...text.toUpperCase()].map(c => PLAIN[c] || c);
  const w = chars.length * 6 - 1;
  let rects = "";
  chars.forEach((c, i) => {
    const g = GLYPHS[c] || GLYPHS["?"];
    g.forEach((row, y) => {
      for (let x = 0; x < 5; x++) if (row & (16 >> x)) rects += `<rect x="${i * 6 + x}" y="${y}" width="1" height="1"/>`;
    });
  });
  // sombra de 1 píxel abajo a la derecha, como en los carteles de 8 bits
  return `<svg width="${w * size + size}" height="${7 * size + size}" viewBox="0 0 ${w + 1} 8" aria-label="${esc(text)}">` +
    `<g fill="rgba(0,0,0,.55)" transform="translate(1 1)">${rects}</g><g fill="${color}">${rects}</g></svg>`;
}
function renderPx(el) {
  const color = el.dataset.color || "var(--ink)";
  el.innerHTML = pixelText(el.dataset.px, Number(el.dataset.size || 3), color);
}
function setPx(id, text, color) {
  const el = $(id);
  el.dataset.px = text;
  if (color) el.dataset.color = color;
  renderPx(el);
}

// ---------------------------------------------------------------- Íconos de píxel
const ICON_GRID = [
  "......kkkk......", "...kkkCCCCkkk...", ".kkCCCCCCCCCCkk.", ".kCCvvvvvvvvCCk.",
  ".kCvllvvvvvvvCk.", ".kCvlvvvvvvvvCk.", ".kCvvvvvvvvGgCk.", ".kCvvvvvvvGGvCk.",
  ".kCvGgvvvGGvvCk.", ".kCvvGGvGGvvvCk.", "..kCvvGGGvvvCk..", "..kCvvvGvvvvCk..",
  "...kCvvvvvvCk...", "....kCvvvvCk....", ".....kCCCCk.....", "......kkkk......",
];
const ICON_COLORS = { k: "#0e0a20", C: "#5eead4", v: "#6d28d9", l: "#c4b5fd", G: "#4ade80", g: "#16a34a" };
function drawGrid(canvas, grid, colors) {
  const ctx = canvas.getContext("2d");
  ctx.clearRect(0, 0, canvas.width, canvas.height);
  grid.forEach((row, y) => [...row].forEach((ch, x) => {
    if (colors[ch]) { ctx.fillStyle = colors[ch]; ctx.fillRect(x, y, 1, 1); }
  }));
}
const ALERT_COLORS = { ...ICON_COLORS, v: "#9f1239", l: "#fda4af", G: "#fbbf24", g: "#b45309" };

const ICONS = {
  home: ["...##...", "..####..", ".######.", "########", ".#....#.", ".#.##.#.", ".#.##.#.", ".######."],
  list: ["########", "#......#", "#.##.#.#", "#......#", "#.###..#", "#......#", "#.##.#.#", "########"],
  prompt: ["########", "#......#", "#.#....#", "#..#...#", "#.#.##.#", "#......#", "########", "........"],
  box: ["........", "########", "#.####.#", "########", "#......#", "#..##..#", "#......#", "########"],
  alert: ["...##...", "...##...", "..#..#..", "..#..#..", ".#.##.#.", ".#....#.", "#..##..#", "########"],
  info: ["..####..", ".#....#.", "#..##..#", "#......#", "#..##..#", "#..##..#", ".#....#.", "..####.."],
  bolt: ["....###.", "...###..", "..###...", ".######.", "....##..", "...##...", "..##....", ".#......"],
  disk: ["########", "#......#", "#.####.#", "#.#..#.#", "#.####.#", "#......#", "#....#.#", "########"],
  wrench: ["......##", ".....#.#", "....#..#", "...#.##.", "..#.#...", ".#.#....", "#.#.....", "##......"],
  rescue: ["..####..", ".#.##.#.", "#..##..#", "########", "########", "#..##..#", ".#.##.#.", "..####.."],
  folder: ["........", "###.....", "#..####.", "########", "#......#", "#......#", "#......#", "########"],
};
const ICON_TINT = { wrench: "#5eead4", rescue: "#fb7185", home: "#5eead4", list: "#c4b5fd", prompt: "#fbbf24", box: "#4ade80", alert: "#fbbf24", info: "#a29cd0", bolt: "#4ade80", disk: "#5eead4", folder: "#c4b5fd" };
function iconSvg(name) {
  const grid = ICONS[name];
  let r = "";
  grid.forEach((row, y) => [...row].forEach((c, x) => { if (c === "#") r += `<rect x="${x}" y="${y}" width="1" height="1"/>`; }));
  return `<svg viewBox="0 0 8 8" width="100%" height="100%" fill="${ICON_TINT[name]}">${r}</svg>`;
}

// ---------------------------------------------------------------- Navegación
function go(page) {
  document.querySelectorAll(".page").forEach(p => p.classList.toggle("active", p.id === "page-" + page));
  document.querySelectorAll(".nav").forEach(n => n.classList.toggle("active", n.dataset.page === page));
  if (page === "vault") loadVault();
  if (page === "repair") loadRepairs();
}

// ---------------------------------------------------------------- Modal de confirmación
function confirmDialog(title, html, okText, okClass = "danger", cancelText = "Cancelar") {
  return new Promise(resolve => {
    setPx("modalTitle", title);
    $("modalBody").innerHTML = html;
    const ok = $("modalOk");
    ok.textContent = okText;
    ok.className = "btn " + okClass;
    $("modalCancel").textContent = cancelText;
    $("modal").classList.remove("hidden");
    const close = v => { $("modal").classList.add("hidden"); ok.onclick = $("modalCancel").onclick = null; resolve(v); };
    ok.onclick = () => close(true);
    $("modalCancel").onclick = () => close(false);
  });
}

// ---------------------------------------------------------------- Estado general
let overview = null;
let definitionTimer = null;
function showDefinitions(automatic) {
  const total = (overview.hashes + automatic.additional_hashes).toLocaleString("es-AR");
  $("statHashes").textContent = total;
  $("aboutHashes").textContent = total;
  $("activeRules").textContent = overview.bundledRules.toLocaleString("es-AR");
  $("definitionStatus").textContent = automatic.updating ? "Comprobando actualizaciones…" :
    automatic.last_check ? "Actualizadas el " + new Date(automatic.last_check).toLocaleString("es-AR") :
      "Base incluida activa";
  clearTimeout(definitionTimer);
  if (automatic.updating) {
    definitionTimer = setTimeout(async () => {
      try { showDefinitions(await invoke("DefinitionStatus")); }
      catch (e) { $("definitionStatus").textContent = "Base disponible para el análisis"; }
    }, 1200);
  }
}

async function loadOverview() {
  overview = await invoke("Overview");
  $("versionChip").textContent = "v" + overview.version;
  $("aboutVersion").textContent = "v" + overview.version;
  showDefinitions(overview.automatic);
  $("importedHashes").textContent = overview.importedHashes == null ? "Base no disponible" : overview.importedHashes.toLocaleString("es-AR");
  $("localRules").textContent = overview.localRules == null ? "Base no disponible" : overview.localRules.toLocaleString("es-AR");
  $("btnClearRules").classList.toggle("hidden", overview.localRules === 0);
  $("statVault").textContent = overview.vault;
  setBadge("vaultBadge", overview.vault, true);
  const chip = $("adminChip");
  chip.textContent = overview.admin ? "ADMIN" : "USUARIO";
  chip.className = "chip " + (overview.admin ? "ok" : "warn");
  $("aboutAdmin").textContent = overview.admin ? "Administrador" : "Usuario estándar";
  $("adminBox").classList.toggle("hidden", overview.admin);
  $("adminPromptToggle").checked = overview.adminPrompt;
  $("contextMenuToggle").checked = overview.contextMenu;
  $("dropHint").classList.toggle("hidden", !overview.admin);
  $("vtKeyStatus").textContent = overview.vtKey ? "Guardada (cifrada con tu cuenta de Windows)" : "Sin cargar";
  $("btnVtClear").classList.toggle("hidden", !overview.vtKey);
  if (overview.pendingScan) scanPaths([overview.pendingScan]);
  $("statLast").textContent = localStorage.getItem("ld.lastScan") || "nunca";
}
function setBadge(id, n, calm = false) {
  const b = $(id);
  b.textContent = n;
  b.classList.toggle("hidden", !n);
  b.classList.toggle("calm", calm);
}

// ---------------------------------------------------------------- Análisis
let pollTimer = null;
let scanTargets = [];
async function startScan(mode) {
  if (mode !== "path") return beginScan(mode, []);
  const folder = await confirmDialog("QUE QUERES ANALIZAR", "<p>¿Querés analizar una carpeta entera o un solo archivo?</p>", "Una carpeta", "", "Un archivo");
  const picked = await invoke("PickPath", { folder });
  if (picked.path) beginScan("path", [picked.path]);
}
function scanPaths(paths) {
  go("home");
  beginScan("path", paths);
}
async function beginScan(mode, paths) {
  try {
    await invoke("StartScan", { mode, paths });
  } catch (e) { return toast(e.message, "err"); }
  scanTargets = paths;
  const path = paths.length > 1 ? paths.length + " elementos" : paths[0];
  $("scanChooser").classList.add("hidden");
  $("scanRunning").classList.remove("hidden");
  $("runMode").textContent = mode === "quick" ? "Análisis rápido" : mode === "full" ? "Discos completos" : path;
  setPx("heroTitle", "ANALIZANDO...", "var(--cyan)");
  $("heroSub").textContent = "Podés seguir usando la PC. No se mueve ningún archivo sin tu confirmación.";
  clearInterval(pollTimer);
  pollTimer = setInterval(pollScan, 400);
}
async function pollScan() {
  const s = await invoke("ScanStatus");
  if (s.counts) {
    $("runScanned").textContent = s.counts.scanned.toLocaleString("es-AR");
    $("runSkipped").textContent = s.counts.skipped.toLocaleString("es-AR");
    $("runErrors").textContent = s.counts.errors.toLocaleString("es-AR");
  }
  $("runElapsed").textContent = Math.round(s.elapsed) + " s";
  if (!s.finished) return;
  clearInterval(pollTimer);
  $("scanRunning").classList.add("hidden");
  $("scanChooser").classList.remove("hidden");
  if (!s.finished.ok) {
    setPx("heroTitle", "NO SE PUDO ANALIZAR", "var(--red)");
    $("heroSub").textContent = s.finished.error;
    return;
  }
  const when = new Date().toLocaleString("es-AR", { dateStyle: "short", timeStyle: "short" });
  localStorage.setItem("ld.lastScan", when);
  $("statLast").textContent = when;
  showResults(s.finished.result);
}

let lastResult = null;
const CONF = {
  known: { tag: "red", label: "Malware conocido", note: "Coincide con la huella SHA-256 de un archivo identificado como malicioso." },
  imported: { tag: "amber", label: "Firma adicional", note: "Coincidencia exacta con una base adicional. Seleccioná el archivo si querés aislarlo." },
  archive: { tag: "amber", label: "Malware dentro de un ZIP", note: "Un archivo comprimido trae adentro una muestra conocida." },
  pattern: { tag: "violet", label: "Regla YARA", note: "Encontró un patrón de detección para revisar." },
  review: { tag: "violet", label: "Para revisar", note: "Tiene rasgos sospechosos pero no es una coincidencia exacta. No se borra automáticamente." },
};
function canIsolate(detection) {
  return ["known", "imported", "archive"].includes(detection.confidence);
}

function showResults(r) {
  lastResult = r;
  const dets = r.detections;
  const bad = dets.filter(canIsolate).length;
  setBadge("resultsBadge", dets.length);
  if (bad) {
    setPx("heroTitle", "AMENAZAS ENCONTRADAS", "var(--red)");
    $("heroSub").textContent = `Se encontraron ${bad} archivos peligrosos. Revisalos en Resultados antes de aislarlos.`;
  } else if (dets.length) {
    setPx("heroTitle", "HAY COSAS PARA REVISAR", "var(--amber)");
    $("heroSub").textContent = "No hay malware conocido, pero algunos archivos tienen rasgos sospechosos.";
  } else {
    setPx("heroTitle", r.cancelled ? "ANALISIS DETENIDO" : "TODO LIMPIO", r.cancelled ? "var(--amber)" : "var(--green)");
    $("heroSub").textContent = r.cancelled ? "Detuviste el análisis antes de terminar." : "No se encontró malware conocido en lo que se revisó.";
  }
  $("rulesWarning").textContent = r.rules_warning || "";
  $("rulesWarning").classList.toggle("hidden", !r.rules_warning);
  $("resultsEmpty").classList.add("hidden");
  $("resultsBody").classList.remove("hidden");
  const c = r.counts;
  $("resultsSummary").innerHTML = `
    <div><div class="big ${bad ? "bad" : "ok"}">${bad ? bad + " amenazas" : "Sin malware conocido"}</div>
    <div class="muted">${esc(r.mode)} · ${c.scanned.toLocaleString("es-AR")} ${c.scanned === 1 ? "archivo" : "archivos"} en ${r.elapsed_seconds.toFixed(1)} s${r.cancelled ? " · detenido" : ""}</div></div>
    <div class="muted" style="margin-left:auto">${c.skipped.toLocaleString("es-AR")} omitidos · ${c.errors.toLocaleString("es-AR")} sin acceso · ${c.limited.toLocaleString("es-AR")} con lectura parcial</div>`;
  $("resultsList").innerHTML = dets.length ? dets.map((d, i) => {
    const k = CONF[d.confidence] || CONF.review;
    const eligible = canIsolate(d);
    return `<div class="item box">
      <input type="checkbox" data-index="${i}" ${!eligible ? "disabled" : d.confidence === "imported" ? "" : "checked"} title="${eligible ? "Incluir en la cuarentena" : "Los indicios se revisan a mano"}">
      <div><div class="title"><span class="tag ${k.tag}">${k.label}</span> ${esc(d.path.split("\\").pop())}</div>
        <div class="path">${esc(d.path)}</div>
        <div class="signals">${d.labels.map(l => `<span class="tag gray">${esc(l)}</span>`).join("")}</div>
        <div class="muted" style="font-size:11.5px;margin-top:6px">${k.note}</div></div>
      <div class="right">${fmtBytes(d.bytes)}<button class="btn small ghost" data-vt-open="${esc(d.sha256)}">VirusTotal</button></div></div>`;
  }).join("") : `<div class="box empty"><p>Nada que aislar. 🎉</p></div>`;
  $("resultsActions").classList.toggle("hidden", !bad);
  $("fileCard").classList.add("hidden");
  if (scanTargets.length === 1 && !r.cancelled) {
    // Si se analizó un solo archivo, se muestra su ficha (si es carpeta, FileInfo falla y no se muestra).
    invoke("FileInfo", { path: scanTargets[0] }).then(info => { showFileCard(info, dets); go("results"); }).catch(() => {});
  }
  if (dets.length || r.rules_warning) go("results");
}

function showFileCard(info, dets) {
  const verdict = dets.some(canIsolate) ? ["red", "Malware conocido"] : dets.length ? ["violet", "Para revisar"] : ["green", "Sin coincidencias"];
  const card = $("fileCard");
  card.className = "box file-card";
  card.innerHTML = `
    <div class="file-head"><b>${esc(info.name || info.path)}</b>
      <span class="tag ${verdict[0]}">${verdict[1]}</span>
      ${info.signed ? `<span class="tag green">Firma digital válida</span>` : ""}</div>
    <div class="path">${esc(info.path)} · ${fmtBytes(info.bytes)}</div>
    <div class="hash-row"><span class="muted">SHA-256</span><code>${esc(info.sha256)}</code><button class="btn small ghost" data-copy="${esc(info.sha256)}">Copiar</button></div>
    <div class="vt-result" id="vtResult">${overview && overview.vtKey ? "Consultando VirusTotal…" : "Para ver acá cuántos antivirus lo detectan, cargá tu clave gratuita de VirusTotal en Ajustes. O abrí el informe en el navegador."}</div>
    <div class="actions left">
      <button class="btn small" data-vt-open="${esc(info.sha256)}">Ver en VirusTotal</button>
      ${overview && overview.vtKey ? `<button class="btn small ghost" data-vt-lookup="${esc(info.sha256)}">Consultar de nuevo</button>` : ""}
    </div>
    <p class="muted" style="font-size:11.5px">A VirusTotal solo se envía la huella SHA-256, nunca el archivo.</p>`;
  if (!dets.length) $("resultsList").innerHTML = "";
  if (overview && overview.vtKey) lookupVirusTotal(info.sha256);
}

async function lookupVirusTotal(sha256) {
  const box = $("vtResult");
  if (!box) return;
  box.className = "vt-result";
  box.textContent = "Consultando VirusTotal…";
  try {
    const r = await invoke("VirusTotalLookup", { sha256 });
    if (!r.found) {
      box.innerHTML = `<b>VirusTotal nunca vio este archivo.</b><small>No hay informes previos con esta huella. Si desconfiás, podés subirlo vos desde la página de VirusTotal.</small>`;
      return;
    }
    const flagged = r.malicious + r.suspicious;
    box.classList.add(r.malicious >= 3 ? "bad" : flagged ? "warn" : "ok");
    const when = r.last_analysis ? new Date(r.last_analysis * 1000).toLocaleDateString("es-AR") : "";
    box.innerHTML = `<b>${flagged ? `${r.malicious} de ${r.engines} antivirus lo marcan como malicioso${r.suspicious ? ` y ${r.suspicious} como sospechoso` : ""}.` : `Ninguno de ${r.engines} antivirus lo detecta.`}</b>
      <small>${r.label ? "Clasificación: " + esc(r.label) + " · " : ""}${when ? "Último análisis: " + when : ""}</small>`;
  } catch (e) {
    box.classList.add("warn");
    box.textContent = e.message;
  }
}

document.addEventListener("click", ev => {
  const open = ev.target.closest("[data-vt-open]");
  if (open) return invoke("OpenVirusTotal", { sha256: open.dataset.vtOpen }).catch(e => toast(e.message, "err"));
  const lookup = ev.target.closest("[data-vt-lookup]");
  if (lookup) return lookupVirusTotal(lookup.dataset.vtLookup);
  const copy = ev.target.closest("[data-copy]");
  if (copy) navigator.clipboard.writeText(copy.dataset.copy).then(() => toast("Huella copiada."));
});

window.__drop = ev => {
  $("dropOverlay").classList.toggle("hidden", ev.kind !== "enter");
  if (ev.kind !== "drop" || !ev.paths || !ev.paths.length) return;
  if ($("scanRunning").classList.contains("hidden")) scanPaths(ev.paths);
  else toast("Esperá a que termine el análisis en curso.", "err");
};

async function isolateSelected() {
  const idx = [...document.querySelectorAll("#resultsList input:checked")].map(i => Number(i.dataset.index));
  if (!idx.length) return toast("Marcá al menos un archivo.", "err");
  const items = idx.map(i => lastResult.detections[i]);
  const total = items.reduce((a, d) => a + d.bytes, 0);
  const ok = await confirmDialog("ANTES DE AISLAR",
    `<p>Se van a mover <b>${items.length} archivos</b> (${fmtBytes(total)}) a la cuarentena. Quedan guardados como datos inertes y los podés restaurar.</p>
     <ul>${items.map(d => `<li>${esc(d.path)}</li>`).join("")}</ul>
     <p class="note">Si alguno es un programa que estás usando, cerralo antes.</p>`,
    `Aislar ${items.length}`);
  if (!ok) return;
  const r = await invoke("Isolate", { indices: idx });
  if (r.isolated.length) toast(`${r.isolated.length} archivos en cuarentena.`);
  r.failed.forEach(f => toast(`${f.path.split("\\").pop()}: ${f.error}`, "err"));
  document.querySelectorAll("#resultsList input:checked").forEach(i => {
    if (r.isolated.includes(lastResult.detections[i.dataset.index].path)) {
      const item = i.closest(".item");
      i.checked = false; i.disabled = true;
      item.style.opacity = 0.5;
      item.querySelector(".title").insertAdjacentHTML("beforeend", ' <span class="tag green">Aislado</span>');
    }
  });
  loadOverview();
}

// ---------------------------------------------------------------- Diagnóstico Win+R
const LEVEL = {
  detection: ["red", "Detección"], action: ["amber", "Acción de seguridad"],
  review: ["violet", "Revisar"], info: ["gray", "Info"],
};
function findingRow(f) {
  const [tag, label] = LEVEL[f.level] || LEVEL.review;
  return '<div class="finding"><div class="ref"><span class="tag ' + tag + '">' + label + '</span> ' + esc(f.reference) +
    (f.time ? ' <span class="muted">· ' + new Date(f.time).toLocaleString("es-AR") + '</span>' : '') +
    '</div>' + f.signals.map(signal => '<div class="muted">▸ ' + esc(signal) + '</div>').join("") + '</div>';
}
// Los avisos informativos (frecuentes en apps legítimas) se agrupan plegados para no tapar lo importante.
function sourceRows(sources) {
  return sources.map(s => {
    const main = s.findings.filter(f => f.level !== "info");
    const info = s.findings.filter(f => f.level === "info");
    const status = main.length ? '<span class="tag red">' + main.length + ' para revisar</span>'
      : info.length ? '<span class="tag gray">' + info.length + ' informativos</span>'
      : s.complete ? '<span class="tag green">OK</span>' : '';
    return '<div class="source box"><div class="source-head"><b>' + esc(s.name) + '</b>' + status +
      (s.complete ? '' : '<span class="tag amber">Lectura parcial</span>') + '</div>' +
      (s.status ? '<div class="muted">' + esc(s.status) + '</div>' : '') +
      main.map(findingRow).join("") +
      (info.length ? '<details class="info-group"><summary>' + info.length +
        (info.length === 1 ? ' aviso informativo' : ' avisos informativos') + ' (no indican infección por sí solos)</summary>' +
        info.map(findingRow).join("") + '</details>' : '') + '</div>';
  }).join("");
}

async function runIntegrity() {
  const button = $("btnIntegrity");
  button.disabled = true;
  $("integrityBody").innerHTML = '<div class="box loading">Revisando memoria y archivos de controladores…</div>';
  try {
    const { sources } = await invoke("Integrity");
    $("integrityBody").innerHTML = sourceRows(sources);
  } catch (e) {
    $("integrityBody").textContent = "";
    toast(e.message, "err");
  } finally { button.disabled = false; }
}

async function inspectOffline(mode) {
  const buttons = document.querySelectorAll("[data-offline]");
  const body = $("offlineBody");
  buttons.forEach(button => { button.disabled = true; });
  try {
    const { path } = await invoke("PickPath", { folder: true });
    if (!path) return;
    body.innerHTML = '<div class="box loading">Revisando el volumen montado…</div>';
    const { report, approvals } = await invoke("OfflineInspect", { mode, path });
    body.innerHTML = '<div class="box offline-summary"><b>' + esc(report.mode) + '</b><div class="ref">' +
      esc(report.root) + '</div><p class="stats-line">' + report.scanned.toLocaleString("es-AR") + ' archivos examinados · ' +
      report.skipped.toLocaleString("es-AR") + ' omitidos · <b>' + report.findings.length + ' coincidencias</b></p>' +
      report.coverage.map(row => '<div class="muted">' + esc(row) + '</div>').join("") + '</div>' +
      report.findings.map(({ detection, references, detail }, index) =>
        '<div class="item box wide"><div><div class="title">' + esc(detection.labels.join(" · ")) +
        '</div><div class="ref">' + esc(detection.path) + '</div><div class="muted">' +
        esc(detail) + '</div>' + references.map(row => '<div class="muted">' + esc(row) + '</div>').join("") +
        '</div>' + (approvals[index] ? '<button class="btn small danger" data-offline-isolate="' +
        esc(approvals[index]) + '">Aislar</button>' : '') + '</div>'
      ).join("");
  } catch (e) {
    body.innerHTML = '<div class="box empty"><p>' + esc(e.message) + '</p></div>';
  } finally {
    buttons.forEach(button => { button.disabled = false; });
  }
}

async function isolateOffline(button) {
  const path = button.closest(".item").querySelector(".ref").textContent;
  button.disabled = true;
  if (!await confirmDialog("AISLAR ARCHIVO",
    '<p>' + esc(path) + '</p><p>Se verificará la huella y se guardará una copia en Cuarentena.</p>', "Aislar")) {
    button.disabled = false;
    return;
  }
  try {
    await invoke("OfflineIsolate", { id: button.dataset.offlineIsolate });
    button.replaceWith(Object.assign(document.createElement("span"), { className: "tag green", textContent: "Aislado" }));
    toast("Archivo en cuarentena.");
    loadOverview();
  } catch (e) {
    button.textContent = "Volvé a analizar";
    toast(e.message, "err");
  }
}

let repairLoading = false;
async function loadRepairs() {
  if (repairLoading) return;
  repairLoading = true;
  $("btnRepair").disabled = true;
  $("repairBody").innerHTML = '<div class="box loading">Buscando reparaciones posibles…</div>';
  try {
    const { choices, backups } = await invoke("RepairList");
    const options = choices.map(({ id, title, detail }) =>
      '<div class="item box wide"><div><div class="title">' + esc(title) + '</div><div class="muted">' + esc(detail) +
      '</div></div><button class="btn small ghost" data-apply-repair="' + esc(id) + '">Aplicar</button></div>'
    ).join("");
    const history = backups.map(({ id, title, status, can_undo }) =>
      '<div class="item box wide"><div><div class="title">' + esc(title) + '</div><div class="muted">' + esc(status) +
      '</div></div>' + (can_undo ? '<button class="btn small ghost" data-undo-repair="' + esc(id) + '">Deshacer</button>' : '') + '</div>'
    ).join("");
    $("repairBody").innerHTML = (options || '<div class="box empty"><p>No hay nada para reparar: el navegador, el proxy y el inicio están en orden.</p></div>')
      + (history ? '<div class="subhead">Respaldos</div>' + history : "");
  } catch (e) {
    $("repairBody").textContent = "";
    toast(e.message, "err");
  } finally {
    repairLoading = false;
    $("btnRepair").disabled = false;
  }
}

async function confirmRepair(button, undo) {
  const title = button.closest(".item").querySelector(".title").textContent;
  const ok = await confirmDialog(undo ? "DESHACER CAMBIO" : "APLICAR REPARACION",
    '<p>' + esc(title) + '</p><p>' + (undo
      ? "Restaurá la entrada solo si sabés que es legítima."
      : "Se guardará el estado anterior. Podés recuperarlo desde Respaldos.") + '</p>',
    undo ? "Deshacer" : "Aplicar");
  if (!ok) return;
  button.disabled = true;
  try {
    await invoke(undo ? "UndoRepair" : "ApplyRepair", { id: undo ? button.dataset.undoRepair : button.dataset.applyRepair });
    toast(undo ? "Cambio restaurado." : "Reparación aplicada.");
  } catch (e) { toast(e.message, "err"); }
  await loadRepairs();
}
async function runAudit() {
  const btn = $("btnAudit");
  btn.disabled = true;
  btn.textContent = "Revisando…";
  $("auditBody").innerHTML = `<div class="box running"><div class="pxbar"><div class="pxbar-fill"></div></div></div>`;
  try {
    const rep = await invoke("Audit");
    const total = rep.sources.reduce((a, s) => a + s.findings.length, 0);
    const mru = rep.sources.find(s => s.name === "Historial Win+R");
    let head = total
      ? `<div class="box warn-box"><p><b>Se encontraron ${total} señales.</b> Revisá cada una. ${mru && mru.findings.length ? "Hay comandos sospechosos en el historial de Win+R: si los pegaste vos desde una página, seguí la guía <button class='link' data-goto='stolen'>¿Me robaron?</button>" : ""}</p></div>`
      : `<div class="box"><p style="color:var(--green)"><b>No se encontraron señales de ClickFix ni persistencia sospechosa.</b></p></div>`;
    $("auditBody").innerHTML = head + rep.sources.map(s => `
      <div class="source box">
        <div class="source-head"><b>${esc(s.name)}</b>
          ${s.findings.length ? `<span class="tag red">${s.findings.length} señales</span>` : s.complete ? `<span class="tag green">OK</span>` : `<span class="tag amber">Parcial</span>`}</div>
        ${s.status ? `<div class="muted" style="font-size:12px;margin-top:4px">${esc(s.status)}</div>` : ""}
        ${s.findings.map(f => {
          const [tag, label] = LEVEL[f.level] || LEVEL.review;
          return `<div class="finding"><div class="ref"><span class="tag ${tag}">${label}</span> ${esc(f.reference)}${f.time ? ` <span class="muted">· ${new Date(f.time).toLocaleString("es-AR")}</span>` : ""}</div>
            ${f.signals.map(x => `<div class="muted">▸ ${esc(x)}</div>`).join("")}</div>`;
        }).join("")}
      </div>`).join("");
  } catch (e) {
    $("auditBody").innerHTML = "";
    toast(e.message, "err");
  } finally {
    btn.disabled = false;
    btn.textContent = "Revisar de nuevo";
  }
}

// ---------------------------------------------------------------- Cuarentena
async function loadVault() {
  const rows = await invoke("VaultList").catch(e => (toast(e.message, "err"), []));
  setBadge("vaultBadge", rows.length, true);
  $("vaultList").innerHTML = rows.length ? rows.map(({ entry, originalExists }) => `
    <div class="item box">
      <span>📦</span>
      <div><div class="title">${esc(entry.detection.path.split("\\").pop())}</div>
        <div class="path">${esc(entry.detection.path)}</div>
        <div class="signals">${entry.detection.labels.map(l => `<span class="tag gray">${esc(l)}</span>`).join("")}</div></div>
      <div class="right">${new Date(entry.recorded).toLocaleString("es-AR", { dateStyle: "short", timeStyle: "short" })}<br>
        <button class="btn small ghost" data-restore="${entry.id}" ${originalExists ? "disabled title='Ya hay un archivo en esa ubicación'" : ""}>Restaurar</button></div>
    </div>`).join("") : `<div class="box empty"><p>La cuarentena está vacía.</p></div>`;
}
async function restore(id) {
  const ok = await confirmDialog("RESTAURAR",
    "<p>El archivo vuelve a su ubicación original y <b>podrá ejecutarse de nuevo</b>. Hacelo solo si estás seguro de que es legítimo.</p>",
    "Restaurar");
  if (!ok) return;
  try { await invoke("Restore", { id }); toast("Archivo restaurado."); }
  catch (e) { toast(e.message, "err"); }
  loadVault(); loadOverview();
}

// ---------------------------------------------------------------- Guía "me robaron"
function initSteps() {
  const saved = JSON.parse(localStorage.getItem("ld.steps") || "{}");
  document.querySelectorAll("#stolenSteps li").forEach(li => {
    const cb = li.querySelector("input");
    cb.checked = !!saved[li.dataset.step];
    li.classList.toggle("done", cb.checked);
    cb.addEventListener("change", () => {
      saved[li.dataset.step] = cb.checked;
      li.classList.toggle("done", cb.checked);
      localStorage.setItem("ld.steps", JSON.stringify(saved));
    });
  });
}

// ---------------------------------------------------------------- Actualizaciones
async function checkUpdate(silent) {
  try {
    const u = await invoke("CheckUpdate");
    if (!u.update_available) { if (!silent) $("updateStatus").textContent = `Estás al día (${u.current_version}).`; return; }
    $("updateStatus").textContent = `Hay una versión nueva: ${u.latest_version}.`;
    if (!u.download_url) return;
    const notes = (u.notes || "").replace(/\*\*(.+?)\*\*/g, "$1").replace(/`([^`]+)`/g, "$1").replace(/^#+\s*/gm, "");
    const ok = await confirmDialog("ACTUALIZACION", `<p>Está disponible <b>${esc(u.latest_version)}</b> (tenés ${esc(u.current_version)}).</p><ul><li style="white-space:pre-wrap">${esc(notes)}</li></ul>`, "Descargar e instalar", "good");
    if (ok) toast((await invoke("InstallUpdate", { url: u.download_url })).message);
  } catch (e) { if (!silent) $("updateStatus").textContent = e.message; }
}

// ---------------------------------------------------------------- Arranque
document.querySelectorAll("[data-px]").forEach(renderPx);
document.querySelectorAll("i[data-icon]").forEach(i => { i.innerHTML = iconSvg(i.dataset.icon); });
drawGrid($("logoMark"), ICON_GRID, ICON_COLORS);
drawGrid($("heroShield"), ICON_GRID, ICON_COLORS);

document.addEventListener("click", ev => {
  const nav = ev.target.closest("[data-page]");
  if (nav) return go(nav.dataset.page);
  const to = ev.target.closest("[data-goto]");
  if (to) return go(to.dataset.goto);
  const link = ev.target.closest("[data-link]");
  if (link) return invoke("OpenLink", { key: link.dataset.link }).catch(e => toast(e.message, "err"));
  const mode = ev.target.closest("[data-mode]");
  if (mode) return startScan(mode.dataset.mode);
  const rest = ev.target.closest("[data-restore]");
  if (rest) return restore(rest.dataset.restore);
  const apply = ev.target.closest("[data-apply-repair]");
  if (apply) return confirmRepair(apply, false);
  const undo = ev.target.closest("[data-undo-repair]");
  if (undo) return confirmRepair(undo, true);
  const offline = ev.target.closest("[data-offline]");
  if (offline) return inspectOffline(offline.dataset.offline);
  const offlineIsolate = ev.target.closest("[data-offline-isolate]");
  if (offlineIsolate) return isolateOffline(offlineIsolate);
});
$("btnCancel").onclick = () => invoke("CancelScan");
$("btnIsolate").onclick = isolateSelected;
$("btnAudit").onclick = runAudit;
$("btnIntegrity").onclick = runIntegrity;
$("btnRepair").onclick = loadRepairs;
$("btnClickfix").onclick = () => { go("system"); runAudit(); };
$("btnOpenVault").onclick = () => invoke("OpenVault").catch(e => toast(e.message, "err"));
$("btnAdmin").onclick = () => invoke("RelaunchAdmin").catch(e => toast(e.message, "err"));
$("btnUpdate").onclick = () => checkUpdate(false);
$("contextMenuToggle").onchange = async ev => {
  try {
    const r = await invoke("SetContextMenu", { enabled: ev.target.checked });
    ev.target.checked = r.contextMenu;
    toast(r.contextMenu ? "Listo: clic derecho → Analizar con LapiDefender." : "Se quitó del clic derecho.");
  } catch (e) { ev.target.checked = !ev.target.checked; toast(e.message, "err"); }
};
$("btnVtSave").onclick = async () => {
  const key = $("vtKeyInput").value.trim();
  if (!key) return toast("Pegá tu clave de VirusTotal.", "err");
  try {
    await invoke("SetVirusTotalKey", { key });
    $("vtKeyInput").value = "";
    await loadOverview();
    toast("Clave guardada.");
  } catch (e) { toast(e.message, "err"); }
};
$("btnVtClear").onclick = async () => {
  try {
    await invoke("SetVirusTotalKey", { key: null });
    await loadOverview();
    toast("Clave quitada.");
  } catch (e) { toast(e.message, "err"); }
};
$("adminPromptToggle").onchange = async ev => {
  try {
    const r = await invoke("SetAdminPrompt", { enabled: ev.target.checked });
    toast(r.adminPrompt ? "Al abrir, LapiDefender va a pedir permisos de administrador." : "LapiDefender va a abrir sin pedir permisos.");
  } catch (e) { ev.target.checked = !ev.target.checked; toast(e.message, "err"); }
};
$("btnImportSignatures").onclick = async () => {
  const ok = await confirmDialog("IMPORTAR FIRMAS",
    "<p>Elegí una base .hsb de una fuente confiable. La importación reemplaza la base local anterior y conserva las firmas incluidas.</p>", "Elegir archivo");
  if (!ok) return;
  try {
    const { count } = await invoke("ImportSignatures");
    if (count !== null) { toast(count + " firmas importadas."); await loadOverview(); }
  } catch (e) { toast(e.message, "err"); }
};
$("btnImportRules").onclick = async () => {
  const button = $("btnImportRules");
  button.disabled = true;
  try {
    const { count } = await invoke("ImportRules");
    if (count !== null) {
      toast(count + " reglas YARA importadas.");
      await loadOverview();
    }
  } catch (e) { toast(e.message, "err"); }
  finally { button.disabled = false; }
};
$("btnClearRules").onclick = async () => {
  const ok = await confirmDialog("QUITAR REGLAS LOCALES",
    "<p>Se quitará de LapiDefender el archivo de reglas YARA que importaste.</p>", "Quitar");
  if (!ok) return;
  try {
    await invoke("ClearRules");
    await loadOverview();
    toast("Reglas locales quitadas.");
  } catch (e) { toast(e.message, "err"); }
};
initSteps();
loadOverview().catch(e => toast(e.message, "err"));
setTimeout(() => checkUpdate(true), 2500);

// Ícono de alerta en el escudo cuando hay amenazas
new MutationObserver(() => {
  const red = $("heroTitle").dataset.color === "var(--red)";
  drawGrid($("heroShield"), ICON_GRID, red ? ALERT_COLORS : ICON_COLORS);
}).observe($("heroTitle"), { attributes: true, attributeFilter: ["data-color"] });
