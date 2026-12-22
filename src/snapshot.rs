//! Fotos del sistema para comparar el antes y el después. Solo guarda texto: no copia archivos ni cambia nada.
use std::{
    collections::{BTreeMap, HashMap},
    fs, io,
    path::PathBuf,
};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use windows_sys::Win32::UI::Shell::FOLDERID_LocalAppData;
use winreg::{RegKey, enums::*, types::FromRegValue};

use crate::{
    audit::{self, safe_label},
    native, persistence, quarantine,
};

const LIMIT: usize = 20;
const MAX_BYTES: u64 = 16 << 20;
const FORMAT: u32 = 1;
const STARTUP: &str = "Programas que arrancan solos";
const TASKS: &str = "Tareas programadas";
const SERVICES: &str = "Servicios";
const DRIVERS: &str = "Controladores";
const HIDDEN: &str = "Arranques ocultos";
const PROGRAMS: &str = "Programas instalados";
const EXTENSIONS: &str = "Extensiones del navegador";
const POLICIES: &str = "Políticas del navegador";
const NETWORK: &str = "Red y navegación";
const PROTECTION: &str = "Protección de Windows";
/// Sin permisos de administrador Windows muestra solo una parte.
const NEEDS_ADMIN: [&str; 4] = [TASKS, HIDDEN, SERVICES, PROTECTION];

#[derive(Clone, Default, Serialize, Deserialize)]
struct Section {
    complete: bool,
    items: BTreeMap<String, String>,
    #[serde(skip)]
    signals: HashMap<String, Vec<String>>,
}

impl Section {
    fn add(&mut self, name: String, value: &str, signals: Vec<String>) {
        let name = safe_label(&name);
        if !signals.is_empty() {
            self.signals.insert(name.clone(), signals);
        }
        self.items.insert(name, safe_label(value));
    }
}

#[derive(Serialize, Deserialize)]
struct Snapshot {
    format: u32,
    id: Uuid,
    taken: DateTime<Utc>,
    admin: bool,
    #[serde(default)]
    automatic: bool,
    sections: BTreeMap<String, Section>,
}

#[derive(Serialize)]
pub struct Summary {
    id: Uuid,
    taken: DateTime<Utc>,
    admin: bool,
    automatic: bool,
    items: usize,
}

#[derive(Debug, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Added,
    Changed,
    Removed,
}

#[derive(Serialize)]
struct Difference {
    kind: Kind,
    name: String,
    before: Option<String>,
    after: Option<String>,
    signals: Vec<String>,
}

#[derive(Serialize)]
struct Group {
    name: String,
    changes: Vec<Difference>,
    /// Por qué no se comparó, o se comparó en parte.
    note: Option<&'static str>,
}

#[derive(Serialize)]
pub struct Comparison {
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    compared: usize,
    groups: Vec<Group>,
}

fn root() -> io::Result<PathBuf> {
    Ok(native::known_folder(&FOLDERID_LocalAppData)?.join(r"LapiDefender\Snapshots"))
}

fn is_admin() -> bool {
    unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0 }
}

/// Abre una clave que puede no existir. `None` y `complete = false` si existe pero no se pudo leer.
fn open(section: &mut Section, hive: isize, view: u32, path: &str) -> Option<RegKey> {
    match RegKey::predef(hive).open_subkey_with_flags(path, KEY_READ | view) {
        Ok(key) => Some(key),
        Err(error) => {
            section.complete &= error.kind() == io::ErrorKind::NotFound;
            None
        }
    }
}

fn startup() -> Section {
    let mut section = Section { complete: true, ..Default::default() };
    for (hive, view, label) in audit::registry_roots() {
        for kind in ["Run", "RunOnce"] {
            let path = format!(r"Software\Microsoft\Windows\CurrentVersion\{kind}");
            let Some(key) = open(&mut section, hive, view, &path) else { continue };
            for (name, value) in key.enum_values().filter_map(Result::ok) {
                if let Ok(command) = String::from_reg_value(&value) {
                    section.add(format!("{name} · {kind} {label}"), &command, audit::signals(&command, true));
                }
            }
        }
    }
    let (files, failures) = persistence::startup_files();
    section.complete &= failures == 0;
    for file in files {
        let folder = if file.common { "carpeta Inicio de todos" } else { "carpeta Inicio" };
        section.add(format!("{} · {folder}", file.name), &file.command, audit::startup_file_signals(&file));
    }
    section
}

fn tasks() -> Section {
    let mut section = Section::default();
    if let Ok((tasks, failures)) = audit::registered_tasks() {
        section.complete = failures == 0;
        for (path, xml) in tasks {
            section.add(path, &audit::task_commands(&xml), audit::task_signals(&xml));
        }
    }
    section
}

/// Servicios y controladores habilitados, con la DLL que carga cada servicio compartido.
fn services() -> (Section, Section) {
    let (mut services, mut drivers) = (Section::default(), Section::default());
    let Some(root) = open(&mut services, HKEY_LOCAL_MACHINE, 0, persistence::SERVICES) else {
        return (services, drivers);
    };
    (services.complete, drivers.complete) = (true, true);
    for name in root.enum_keys().filter_map(Result::ok) {
        let Ok(key) = root.open_subkey(&name) else { continue };
        let (Ok(kind), Ok(start)) = (key.get_value::<u32, _>("Type"), key.get_value::<u32, _>("Start")) else { continue };
        let image: String = key.get_value("ImagePath").unwrap_or_default();
        // 0x80: copia por sesión de un servicio de usuario. Cambia de nombre en cada inicio.
        if start >= 4 || kind & 0x80 != 0 || volatile_driver(&name, &image) {
            continue;
        }
        if kind & 0x30 != 0 {
            let dll = key.open_subkey("Parameters").and_then(|key| key.get_value::<String, _>("ServiceDll"));
            let value = dll.map_or_else(|_| image.clone(), |dll| format!("{image} → {dll}"));
            services.add(name, &value, audit::service_signals(&value));
        } else {
            drivers.add(name, &image, Vec::new());
        }
    }
    (services, drivers)
}

/// Defender recrea este controlador con otro nombre cada vez que actualiza sus definiciones.
fn volatile_driver(name: &str, image: &str) -> bool {
    name.starts_with("MpKsl") && image.to_ascii_lowercase().contains(r"\windows defender\definition updates\")
}

fn hidden() -> Section {
    let mut section = Section { complete: true, ..Default::default() };
    for (machine, name, command) in persistence::winlogon() {
        let scope = if machine { "equipo" } else { "usuario" };
        section.add(format!("Escritorio de Windows · {name} del {scope}"), &command, vec!["Reemplaza el arranque normal de Windows".into()]);
    }
    for item in persistence::debuggers() {
        section.add(format!("Al abrir {}", item.program), &item.command, vec!["Windows ejecuta otro programa en su lugar".into()]);
    }
    match persistence::wmi_consumers() {
        Ok(items) => for (name, command) in items {
            let mut signals = vec!["Evento WMI que ejecuta un programa".to_owned()];
            signals.extend(audit::signals(&command, true));
            section.add(format!("WMI · {name}"), &command, signals);
        },
        Err(_) => section.complete = false,
    }
    section
}

fn programs() -> Section {
    let mut section = Section { complete: true, ..Default::default() };
    for (hive, view, _) in audit::registry_roots() {
        let Some(root) = open(&mut section, hive, view, r"Software\Microsoft\Windows\CurrentVersion\Uninstall") else { continue };
        for id in root.enum_keys().filter_map(Result::ok) {
            let Ok(key) = root.open_subkey_with_flags(&id, KEY_READ | view) else { continue };
            let name: String = key.get_value("DisplayName").unwrap_or_default();
            if name.trim().is_empty() || key.get_value::<u32, _>("SystemComponent").is_ok_and(|hidden| hidden == 1) {
                continue;
            }
            let version: String = key.get_value("DisplayVersion").unwrap_or_default();
            section.add(name, &version, Vec::new());
        }
    }
    section
}

const BROWSERS: [(&str, &str, &str); 3] = [
    ("Chrome", r"Google\Chrome\User Data", r"Software\Policies\Google\Chrome"),
    ("Edge", r"Microsoft\Edge\User Data", r"Software\Policies\Microsoft\Edge"),
    ("Brave", r"BraveSoftware\Brave-Browser\User Data", r"Software\Policies\BraveSoftware\Brave"),
];

fn folders(path: &std::path::Path) -> io::Result<Vec<PathBuf>> {
    match fs::read_dir(path) {
        Ok(entries) => Ok(entries.filter_map(Result::ok).map(|entry| entry.path()).filter(|path| path.is_dir()).collect()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(error),
    }
}

fn extensions() -> Section {
    let mut section = Section::default();
    let Ok(local) = native::known_folder(&FOLDERID_LocalAppData) else { return section };
    section.complete = true;
    for (browser, data, _) in BROWSERS {
        let Ok(profiles) = folders(&local.join(data)) else {
            section.complete = false;
            continue;
        };
        for profile in profiles {
            let Ok(installed) = folders(&profile.join("Extensions")) else {
                section.complete = false;
                continue;
            };
            let label = profile.file_name().unwrap_or_default().to_string_lossy().into_owned();
            for extension in installed {
                let id = extension.file_name().unwrap_or_default().to_string_lossy().into_owned();
                if id.len() == 32 && id.bytes().all(|byte| byte.is_ascii_lowercase()) {
                    let name = folders(&extension).unwrap_or_default().iter().find_map(|version| extension_name(version));
                    section.add(format!("{id} · {browser} {label}"), &name.unwrap_or_default(), Vec::new());
                }
            }
        }
    }
    section
}

fn extension_name(version: &std::path::Path) -> Option<String> {
    let manifest = version.join("manifest.json");
    if fs::metadata(&manifest).ok()?.len() > 1 << 20 {
        return None;
    }
    let text = fs::read_to_string(manifest).ok()?;
    let value: serde_json::Value = serde_json::from_str(text.trim_start_matches('\u{feff}')).ok()?;
    let name = value.get("name")?.as_str()?;
    // Los nombres traducidos apuntan a otro archivo: alcanza con el identificador.
    (!name.starts_with("__MSG_")).then(|| name.to_owned())
}

fn policies() -> Section {
    let mut section = Section { complete: true, ..Default::default() };
    // Windows comparte estas claves entre 32 y 64 bits.
    for (hive, view, label) in [(HKEY_CURRENT_USER, 0, "usuario"), (HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY, "equipo")] {
        for (browser, _, path) in BROWSERS {
            let Some(key) = open(&mut section, hive, view, path) else { continue };
            for (name, value) in key.enum_values().filter_map(Result::ok) {
                section.add(format!("{browser} · {name} · {label}"), &value.to_string(), Vec::new());
            }
            for child in key.enum_keys().filter_map(Result::ok) {
                let Ok(list) = key.open_subkey(&child) else { continue };
                for (name, value) in list.enum_values().filter_map(Result::ok) {
                    let forced = child.eq_ignore_ascii_case("ExtensionInstallForcelist");
                    let signals = if forced { vec!["Obliga al navegador a tener esta extensión".into()] } else { Vec::new() };
                    section.add(format!("{browser} · {child} {name} · {label}"), &value.to_string(), signals);
                }
            }
        }
    }
    section
}

fn hosts_lines(text: &str) -> impl Iterator<Item = (String, String)> + '_ {
    text.lines().flat_map(|line| {
        let mut words = line.split('#').next().unwrap_or_default().split_whitespace();
        let address = words.next().unwrap_or_default().to_owned();
        words.map(move |host| (host.to_ascii_lowercase(), address.clone())).collect::<Vec<_>>()
    })
}

fn network() -> Section {
    let mut section = Section { complete: true, ..Default::default() };
    match native::windows_dir().and_then(|path| fs::read(path.join(r"System32\drivers\etc\hosts"))) {
        Ok(bytes) => for (host, address) in hosts_lines(&String::from_utf8_lossy(&bytes)) {
            let blocked = !persistence::blocked_sites(&format!("{address} {host}")).is_empty();
            let signals = if blocked { vec!["Bloquea o desvía un sitio de seguridad".into()] } else { Vec::new() };
            section.add(format!("Archivo hosts · {host}"), &address, signals);
        },
        Err(error) => section.complete &= error.kind() == io::ErrorKind::NotFound,
    }
    if let Some(key) = open(&mut section, HKEY_CURRENT_USER, 0, r"Software\Microsoft\Windows\CurrentVersion\Internet Settings") {
        if key.get_value::<u32, _>("ProxyEnable").is_ok_and(|on| on == 1) {
            let server: String = key.get_value("ProxyServer").unwrap_or_default();
            section.add("Proxy del usuario".into(), &server, vec!["Tu navegación pasa por otro equipo o programa".into()]);
        }
        if let Ok(url) = key.get_value::<String, _>("AutoConfigURL") {
            section.add("Configuración automática de proxy".into(), &url, vec!["Un archivo externo decide por dónde navegás".into()]);
        }
    }
    if let Some(key) = open(&mut section, HKEY_LOCAL_MACHINE, 0, r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces") {
        for id in key.enum_keys().filter_map(Result::ok) {
            let servers: String = key.open_subkey(&id).and_then(|key| key.get_value("NameServer")).unwrap_or_default();
            if !servers.is_empty() {
                section.add(format!("DNS fijo · {id}"), &servers, Vec::new());
            }
        }
    }
    section
}

fn protection() -> Section {
    let mut section = Section { complete: true, ..Default::default() };
    let state = if persistence::realtime_off() { "apagada" } else { "prendida" };
    let signals = if state == "apagada" { vec!["Windows quedó sin protección en tiempo real".into()] } else { Vec::new() };
    section.add("Protección en tiempo real de Defender".into(), state, signals);
    match persistence::exclusions() {
        Ok(items) => for item in items {
            section.add(format!("Exclusión de Defender · {item}"), "", vec!["Defender no lo revisa".into()]);
        },
        Err(_) => section.complete = false,
    }
    section
}

fn capture() -> Snapshot {
    let sections = std::thread::scope(|scope| {
        // Cada lectura COM corre en su propio hilo.
        let tasks = scope.spawn(tasks);
        let hidden = scope.spawn(hidden);
        let startup = scope.spawn(startup);
        let (services, drivers) = services();
        let mut sections = BTreeMap::from([
            (SERVICES.to_owned(), services),
            (DRIVERS.to_owned(), drivers),
            (PROGRAMS.to_owned(), programs()),
            (EXTENSIONS.to_owned(), extensions()),
            (POLICIES.to_owned(), policies()),
            (NETWORK.to_owned(), network()),
            (PROTECTION.to_owned(), protection()),
        ]);
        for (name, work) in [(TASKS, tasks), (HIDDEN, hidden), (STARTUP, startup)] {
            sections.insert(name.to_owned(), work.join().unwrap_or_default());
        }
        sections
    });
    Snapshot { format: FORMAT, id: Uuid::new_v4(), taken: Utc::now(), admin: is_admin(), automatic: false, sections }
}

fn read(id: Uuid) -> io::Result<Snapshot> {
    let path = root()?.join(format!("{id}.json"));
    if fs::metadata(&path)?.len() > MAX_BYTES {
        return Err(io::Error::other("La foto guardada está dañada."));
    }
    let snapshot: Snapshot = serde_json::from_slice(&fs::read(path)?).map_err(|_| io::Error::other("La foto guardada está dañada."))?;
    if snapshot.id != id || snapshot.format != FORMAT {
        return Err(io::Error::other("La foto guardada no es de esta versión de LapiDefender."));
    }
    Ok(snapshot)
}

fn summary(snapshot: &Snapshot) -> Summary {
    let items = snapshot.sections.values().map(|section| section.items.len()).sum();
    Summary { id: snapshot.id, taken: snapshot.taken, admin: snapshot.admin, automatic: snapshot.automatic, items }
}

/// Fotos guardadas, de la más nueva a la más vieja.
pub fn list() -> io::Result<Vec<Summary>> {
    let entries = match fs::read_dir(root()?) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut found: Vec<Summary> = entries
        .filter_map(Result::ok)
        .filter_map(|entry| Uuid::parse_str(entry.file_name().to_str()?.strip_suffix(".json")?).ok())
        .filter_map(|id| read(id).ok())
        .map(|snapshot| summary(&snapshot))
        .collect();
    found.sort_by_key(|item| std::cmp::Reverse(item.taken));
    Ok(found)
}

pub fn take() -> io::Result<Summary> {
    save(false)
}

/// Qué primera foto falta. La de administrador es más completa: se saca aunque ya haya una común.
fn first_missing(admin: bool, saved: &[Summary]) -> bool {
    if admin { !saved.iter().any(|item| item.admin) } else { saved.is_empty() }
}

/// Saca la primera foto al abrir el programa. Una sola vez: si después la borran, no vuelve a aparecer.
pub fn take_first() -> io::Result<Option<Summary>> {
    let admin = is_admin();
    let folder = root()?;
    let marker = folder.join(if admin { "first-admin" } else { "first-user" });
    if marker.try_exists()? {
        return Ok(None);
    }
    let taken = if first_missing(admin, &list()?) { Some(save(true)?) } else { None };
    quarantine::initialize_root(&folder)?;
    fs::write(marker, b"")?;
    Ok(taken)
}

fn save(automatic: bool) -> io::Result<Summary> {
    if list()?.len() >= LIMIT {
        return Err(io::Error::other(format!("Ya hay {LIMIT} fotos guardadas. Borrá alguna que no uses.")));
    }
    let snapshot = Snapshot { automatic, ..capture() };
    let folder = root()?;
    quarantine::initialize_root(&folder)?;
    let bytes = serde_json::to_vec(&snapshot).map_err(io::Error::other)?;
    let partial = folder.join(format!("{}.tmp", snapshot.id));
    fs::write(&partial, bytes)?;
    fs::rename(partial, folder.join(format!("{}.json", snapshot.id)))?;
    Ok(summary(&snapshot))
}

pub fn delete(id: Uuid) -> io::Result<()> {
    fs::remove_file(root()?.join(format!("{id}.json")))
}

fn difference(name: &str, before: &Section, after: &Section, same_rights: bool) -> Group {
    let mut group = Group { name: name.to_owned(), changes: Vec::new(), note: None };
    let unread = |section: &Section| !section.complete && section.items.is_empty();
    if NEEDS_ADMIN.contains(&name) && !same_rights {
        group.note = Some("No se comparó: una foto se sacó como administrador y la otra no.");
        return group;
    }
    if unread(before) || unread(after) {
        group.note = Some("No se comparó: Windows no dejó leer esta parte. Probá como administrador.");
        return group;
    }
    if !before.complete || !after.complete {
        group.note = Some("Lectura parcial: puede faltar algún cambio.");
    }
    for (item, value) in &after.items {
        let old = before.items.get(item);
        if old == Some(value) {
            continue;
        }
        group.changes.push(Difference {
            kind: if old.is_some() { Kind::Changed } else { Kind::Added },
            name: item.clone(),
            before: old.cloned(),
            after: Some(value.clone()),
            signals: after.signals.get(item).cloned().unwrap_or_default(),
        });
    }
    // Con una lectura incompleta no se puede afirmar que algo desapareció.
    if after.complete {
        for (item, value) in before.items.iter().filter(|(item, _)| !after.items.contains_key(*item)) {
            group.changes.push(Difference { kind: Kind::Removed, name: item.clone(), before: Some(value.clone()), after: None, signals: Vec::new() });
        }
    }
    group.changes.sort_by_key(|change| change.signals.is_empty());
    group
}

fn compare_with(before: &Snapshot, after: &Snapshot) -> Comparison {
    let order = [STARTUP, TASKS, HIDDEN, SERVICES, DRIVERS, PROTECTION, NETWORK, EXTENSIONS, POLICIES, PROGRAMS];
    let empty = Section::default();
    let groups = order
        .into_iter()
        .map(|name| {
            let side = |snapshot: &'_ Snapshot| snapshot.sections.get(name).cloned().unwrap_or_else(|| empty.clone());
            difference(name, &side(before), &side(after), before.admin == after.admin)
        })
        .collect();
    let compared = after.sections.values().map(|section| section.items.len()).sum();
    Comparison { from: before.taken, to: after.taken, compared, groups }
}

/// Compara una foto guardada con el sistema ahora.
pub fn compare(id: Uuid) -> io::Result<Comparison> {
    Ok(compare_with(&read(id)?, &capture()))
}

/// Compara con la última foto guardada.
pub fn compare_latest() -> io::Result<Comparison> {
    let latest = list()?.first().map(|item| item.id).ok_or_else(|| io::Error::other("Todavía no hay fotos guardadas."))?;
    compare(latest)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn section(complete: bool, items: &[(&str, &str)]) -> Section {
        let mut section = Section { complete, ..Default::default() };
        for (name, value) in items {
            section.add((*name).into(), value, audit::signals(value, true));
        }
        section
    }

    #[test]
    fn reports_added_changed_and_removed() {
        let before = section(true, &[("igual", "a.exe"), ("cambia", "b.exe"), ("se va", "c.exe")]);
        let after = section(true, &[("igual", "a.exe"), ("cambia", "powershell -enc AAAA"), ("nuevo", "d.exe")]);
        let group = difference(STARTUP, &before, &after, true);
        let kinds: Vec<_> = group.changes.iter().map(|change| (&change.kind, change.name.as_str())).collect();
        // Lo sospechoso va primero.
        assert_eq!(kinds, [(&Kind::Changed, "cambia"), (&Kind::Added, "nuevo"), (&Kind::Removed, "se va")]);
        assert!(!group.changes[0].signals.is_empty() && group.note.is_none());
    }

    #[test]
    fn incomplete_reads_do_not_invent_changes() {
        let before = section(true, &[("a", "1"), ("b", "2")]);
        let partial = difference(STARTUP, &before, &section(false, &[("a", "1")]), true);
        assert!(partial.changes.is_empty() && partial.note.is_some());
        let unread = difference(STARTUP, &section(false, &[]), &before, true);
        assert!(unread.changes.is_empty() && unread.note.is_some());
        for name in NEEDS_ADMIN {
            let rights = difference(name, &section(true, &[]), &before, false);
            assert!(rights.changes.is_empty() && rights.note.is_some());
        }
    }

    #[test]
    fn two_captures_in_a_row_are_equal_after_saving() {
        let first = capture();
        let saved: Snapshot = serde_json::from_slice(&serde_json::to_vec(&first).unwrap()).unwrap();
        let result = compare_with(&saved, &first);
        assert!(result.groups.iter().all(|group| group.changes.is_empty()));
        assert!(result.compared > 50);
    }

    #[test]
    fn first_photo_is_taken_once_per_permission_level() {
        let saved = |admin| Summary { id: Uuid::new_v4(), taken: Utc::now(), admin, automatic: true, items: 1 };
        assert!(first_missing(false, &[]) && first_missing(true, &[]));
        assert!(first_missing(true, &[saved(false)]));
        assert!(!first_missing(false, &[saved(true)]) && !first_missing(true, &[saved(true)]));
    }

    #[test]
    fn hosts_are_read_one_by_one() {
        let lines: Vec<_> = hosts_lines("# nota\n0.0.0.0 A.com b.com # x\n\n").collect();
        assert_eq!(lines, [("a.com".into(), "0.0.0.0".into()), ("b.com".into(), "0.0.0.0".to_owned())]);
    }
}
