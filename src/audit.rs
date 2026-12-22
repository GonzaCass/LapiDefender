use std::{io, thread};

use chrono::{DateTime, Utc};
use regex::Regex;
use roxmltree::{Document, Node};
use serde::Serialize;
use std::sync::LazyLock;
use windows::{
    Win32::System::{
        Com::{
            CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
            CoUninitialize,
        },
        TaskScheduler::{ITaskFolder, ITaskService, TaskScheduler},
        Variant::VARIANT,
    },
    core::BSTR,
};
use winreg::{RegKey, enums::*};

use crate::{native, persistence};

const EVENT_LIMIT: usize = 250;
const DAYS: u32 = 7;
const RUN_MRU: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU";
const STARTUP: &str = r"Software\Microsoft\Windows\CurrentVersion";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Review,
    Detection,
    Action,
    Info,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub level: Level,
    pub reference: String,
    pub time: Option<DateTime<Utc>>,
    pub signals: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct Source {
    pub name: &'static str,
    pub status: String,
    pub complete: bool,
    pub findings: Vec<Finding>,
}

impl Source {
    pub(crate) fn new(name: &'static str) -> Self {
        Self {
            name,
            status: String::new(),
            complete: true,
            findings: Vec::new(),
        }
    }

    pub(crate) fn unavailable(mut self, message: impl Into<String>) -> Self {
        self.status = message.into();
        self.complete = false;
        self
    }

    pub(crate) fn add(&mut self, level: Level, reference: String, signals: Vec<String>) {
        if !signals.is_empty() {
            self.findings.push(Finding {
                level,
                reference,
                time: None,
                signals,
            });
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub generated_utc: DateTime<Utc>,
    pub event_window_days: u32,
    pub sources: Vec<Source>,
}

impl Report {
    pub fn findings(&self) -> impl Iterator<Item = (&Source, &Finding)> {
        self.sources
            .iter()
            .flat_map(|source| source.findings.iter().map(move |finding| (source, finding)))
    }
}

fn rule(pattern: &str) -> Regex {
    Regex::new(&format!("(?i){pattern}")).expect("patrón de diagnóstico válido")
}

static HOST: LazyLock<Regex> = LazyLock::new(|| {
    rule(r"\b(?:powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32|msiexec)(?:\.exe)?\b")
});
static REMOTE: LazyLock<Regex> = LazyLock::new(|| rule(r"https?://|ftp://|\\\\[a-z0-9_.-]+\\"));
static DOWNLOAD: LazyLock<Regex> = LazyLock::new(|| {
    rule(
        r"\b(?:invoke-webrequest|invoke-restmethod|start-bitstransfer|iwr|irm|curl|wget|downloadstring|downloadfile)\b",
    )
});
static EXECUTION: LazyLock<Regex> = LazyLock::new(|| {
    rule(
        r"\b(?:invoke-expression|iex|start-process|invoke-command)\b|(?:^|[;|])\s*&\s|\[\s*scriptblock\s*\]\s*::\s*create",
    )
});
static ENCODED: LazyLock<Regex> = LazyLock::new(|| {
    rule(r"(?:^|\s)-(?:e|ec|en|enc|enco|encod|encodedcommand|encodedarguments)(?:[\s:]|$)")
});
static BYPASS: LazyLock<Regex> =
    LazyLock::new(|| rule(r#"(?:^|\s)-(?:ep|executionpolicy)\s+['"]?bypass\b"#));
static HIDDEN: LazyLock<Regex> =
    LazyLock::new(|| rule(r#"(?:^|\s)-(?:w|windowstyle)\s+['"]?hidden\b"#));
static WRITABLE: LazyLock<Regex> = LazyLock::new(|| {
    rule(
        r"%(?:temp|tmp|appdata|localappdata|public)%|\$env:(?:temp|tmp|appdata|localappdata|public)\b|\\(?:appdata\\(?:local|roaming|locallow)|temp|downloads|users\\public)\\",
    )
});
static TEMP_EXE: LazyLock<Regex> = LazyLock::new(|| {
    rule(r#"(?:%(?:temp|tmp)%|\$env:(?:temp|tmp)\b|\\temp)\\[^"\r\n]*?\.exe(?:$|[\s'"])"#)
});
static SCRIPT: LazyLock<Regex> =
    LazyLock::new(|| rule(r#"\.(?:hta|js|jse|vbs|vbe|ps1|bat|cmd|wsf)(?:$|[\s'";])"#));
static INLINE: LazyLock<Regex> = LazyLock::new(|| rule(r"\b(?:javascript|vbscript):"));
static DISK_DOWNLOAD: LazyLock<Regex> =
    LazyLock::new(|| rule(r"\b(?:downloadfile|start-bitstransfer|outfile)\b"));
static LOADER: LazyLock<Regex> =
    LazyLock::new(|| rule(r"\b(?:mshta|regsvr32|rundll32|wscript|cscript|msiexec)(?:\.exe)?\b"));
static DEFENDER_NAME: LazyLock<Regex> =
    LazyLock::new(|| rule(r"\A[a-z0-9]{1,24}:[a-z0-9_.-]{1,24}/[a-z0-9_.!+-]{1,85}\z"));

pub(crate) fn signals(command: &str, persistence: bool) -> Vec<String> {
    let host = HOST.is_match(command);
    let remote = REMOTE.is_match(command);
    let download = remote && DOWNLOAD.is_match(command);
    let writable = WRITABLE.is_match(command);
    [
        (
            host && ENCODED.is_match(command),
            "Argumentos de ejecución codificados",
        ),
        (
            download && EXECUTION.is_match(command),
            "Descarga remota y ejecución en el mismo comando",
        ),
        (
            download && host && DISK_DOWNLOAD.is_match(command),
            "Intérprete y descarga remota a disco",
        ),
        (
            host && (remote || writable) && BYPASS.is_match(command),
            "Intérprete con política Bypass y origen remoto o escribible",
        ),
        (
            host && download && HIDDEN.is_match(command),
            "Intérprete oculto con descarga remota",
        ),
        (
            host && INLINE.is_match(command),
            "Intérprete con script en línea",
        ),
        (
            remote && LOADER.is_match(command),
            "Intérprete o instalador con referencia remota",
        ),
        (
            writable && (host || persistence) && SCRIPT.is_match(command),
            "Script en una ubicación escribible por el usuario",
        ),
        (
            persistence && writable && host,
            "Inicio automático con intérprete y ruta escribible",
        ),
        (
            persistence && TEMP_EXE.is_match(command),
            "Inicio automático de un ejecutable en una carpeta temporal",
        ),
    ]
    .into_iter()
    .filter(|(matched, _)| *matched)
    .map(|(_, message)| message.to_owned())
    .collect()
}

pub(crate) fn safe_label(value: &str) -> String {
    value.chars().filter(|ch| !ch.is_control() && !matches!(ch, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}')).take(180).collect()
}

pub fn run() -> Report {
    let sources = thread::scope(|scope| {
        let mut workers = vec![
            ("Historial Win+R", scope.spawn(run_mru)),
            ("Inicio automático", scope.spawn(startup)),
            ("Tareas programadas", scope.spawn(tasks)),
            ("Arranques ocultos", scope.spawn(hidden_startup)),
            ("Protección de Windows", scope.spawn(protection)),
            ("Políticas de navegador", scope.spawn(browser_policies)),
        ];
        for log in EVENT_LOGS {
            workers.push((log.name, scope.spawn(move || events(log))));
        }
        workers
            .into_iter()
            .map(|(name, worker)| {
                worker
                    .join()
                    .unwrap_or_else(|_| Source::new(name).unavailable("Lectura interrumpida"))
            })
            .collect()
    });
    Report {
        generated_utc: Utc::now(),
        event_window_days: DAYS,
        sources,
    }
}

fn run_mru() -> Source {
    let mut result = Source::new("Historial Win+R");
    let root = RegKey::predef(HKEY_CURRENT_USER);
    let key = match root.open_subkey(RUN_MRU) {
        Ok(key) => key,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            result.status = "Sin historial Win+R para el usuario actual".into();
            return result;
        }
        Err(error) => return result.unavailable(format!("No se pudo consultar RunMRU ({error})")),
    };
    let mut failures = 0;
    let mut entries: Vec<_> = key
        .enum_values()
        .filter_map(|value| match value {
            Ok((name, value)) if name.len() == 1 && name.as_bytes()[0].is_ascii_lowercase() => {
                Some((name, value))
            }
            Ok(_) => None,
            Err(_) => {
                failures += 1;
                None
            }
        })
        .collect();
    let order: String = key.get_value("MRUList").unwrap_or_default();
    entries.sort_by_key(|(name, _)| order.find(name).unwrap_or(usize::MAX));
    let count = entries.len();
    for (name, value) in entries {
        if let Ok(command) = <String as winreg::types::FromRegValue>::from_reg_value(&value) {
            result.add(
                Level::Review,
                format!("RunMRU · valor {name}"),
                signals(&command, false),
            );
        }
    }
    result.complete = failures == 0;
    result.status = format!("{count} entradas del usuario actual · sin hora por comando");
    if failures != 0 {
        result
            .status
            .push_str(&format!(" · {failures} errores de lectura"));
    }
    result
}

pub(crate) fn registry_roots() -> [(isize, u32, &'static str); 3] {
    [
        (HKEY_CURRENT_USER, 0, "HKCU"),
        (HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY, "HKLM 64 bits"),
        (HKEY_LOCAL_MACHINE, KEY_WOW64_32KEY, "HKLM 32 bits"),
    ]
}

fn startup() -> Source {
    let mut result = Source::new("Inicio automático");
    let (mut total, mut failed) = (0, 0);
    for (hive, view, label) in registry_roots() {
        let root = RegKey::predef(hive);
        for kind in ["Run", "RunOnce"] {
            let path = format!(r"{STARTUP}\{kind}");
            let key = match root.open_subkey_with_flags(&path, KEY_READ | view) {
                Ok(key) => key,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(_) => {
                    failed += 1;
                    continue;
                }
            };
            for entry in key.enum_values() {
                match entry {
                    Ok((name, value)) => {
                        if let Ok(command) =
                            <String as winreg::types::FromRegValue>::from_reg_value(&value)
                        {
                            total += 1;
                            result.add(
                                Level::Review,
                                format!(r"{label}\{path} [{}]", safe_label(&name)),
                                signals(&command, true),
                            );
                        }
                    }
                    Err(_) => failed += 1,
                }
            }
        }
    }
    let (files, failures) = persistence::startup_files();
    failed += failures;
    for file in &files {
        let folder = if file.common { "Carpeta Inicio de todos los usuarios" } else { "Carpeta Inicio" };
        result.add(
            Level::Review,
            format!(r"{folder}\{}", safe_label(&file.name)),
            startup_file_signals(file),
        );
    }
    result.complete = failed == 0;
    result.status = format!("{total} entradas Run y RunOnce · {} en la carpeta Inicio · {failed} errores", files.len());
    result
}

pub(crate) fn startup_file_signals(file: &persistence::StartupFile) -> Vec<String> {
    let mut found = signals(&file.command, true);
    if found.is_empty() && SCRIPT.is_match(&file.command) {
        found.push("Script que se ejecuta al iniciar sesión".into());
    }
    found
}

pub(crate) fn service_signals(image: &str) -> Vec<String> {
    let mut found = signals(image, true);
    if found.is_empty() && WRITABLE.is_match(image) {
        found.push("Servicio en una carpeta que cualquier programa puede modificar".into());
    }
    found
}

fn hidden_startup() -> Source {
    let mut result = Source::new("Arranques ocultos");
    let mut problems = Vec::new();
    for (machine, name, _) in persistence::winlogon() {
        let hive = if machine { "HKLM" } else { "HKCU" };
        result.add(
            Level::Review,
            format!(r"{hive}\{} [{name}]", persistence::WINLOGON),
            vec!["Reemplaza el arranque normal del escritorio de Windows".into()],
        );
    }
    for item in persistence::debuggers() {
        result.add(
            Level::Review,
            format!("Al abrir {}", safe_label(&item.program)),
            vec!["Windows ejecuta otro programa en su lugar (Debugger)".into()],
        );
    }
    let services = persistence::services().unwrap_or_else(|_| {
        problems.push("servicios sin leer");
        Vec::new()
    });
    for service in &services {
        result.add(
            Level::Review,
            format!("Servicio {}", safe_label(&service.name)),
            service_signals(&service.image),
        );
    }
    match persistence::wmi_consumers() {
        Ok(items) => {
            for (name, command) in items {
                let mut found = vec!["Evento WMI que ejecuta un programa o script".to_owned()];
                found.extend(signals(&command, true));
                result.add(Level::Review, format!("WMI · {}", safe_label(&name)), found);
            }
        }
        Err(_) => problems.push("WMI requiere permisos de administrador"),
    }
    result.complete = problems.is_empty();
    result.status = format!("{} servicios, Winlogon, depuradores y WMI", services.len());
    for problem in problems {
        result.status.push_str(&format!(" · {problem}"));
    }
    result
}

fn protection() -> Source {
    let mut result = Source::new("Protección de Windows");
    let mut problems = Vec::new();
    if persistence::realtime_off() {
        result.add(
            Level::Review,
            "Microsoft Defender".into(),
            vec!["La protección en tiempo real está apagada. Si no la apagaste vos, prendela en Seguridad de Windows".into()],
        );
    }
    match persistence::exclusions() {
        Ok(items) => {
            for item in items {
                let risky = WRITABLE.is_match(&format!(r"{item}\")) || item.trim_end_matches('\\').ends_with(':');
                result.add(
                    if risky { Level::Review } else { Level::Info },
                    format!("Exclusión {}", safe_label(&item)),
                    vec!["Defender no lo revisa. Se quita en Seguridad de Windows, Exclusiones".into()],
                );
            }
        }
        Err(_) => problems.push("las exclusiones requieren permisos de administrador"),
    }
    match persistence::hosts_blocks() {
        Ok(sites) if !sites.is_empty() => result.add(
            Level::Review,
            r"System32\drivers\etc\hosts".into(),
            vec![format!("Bloquea o desvía sitios de seguridad: {}", sites.join(", "))],
        ),
        Ok(_) => {}
        Err(_) => problems.push("hosts sin leer"),
    }
    if let Ok(key) = RegKey::predef(HKEY_CURRENT_USER).open_subkey(format!(r"{STARTUP}\Internet Settings")) {
        if key.get_value::<u32, _>("ProxyEnable").is_ok_and(|on| on == 1) {
            result.add(Level::Info, "Proxy del usuario".into(), vec!["Tu navegación pasa por otro equipo o programa".into()]);
        }
        if key.get_value::<String, _>("AutoConfigURL").is_ok_and(|url| !url.is_empty()) {
            result.add(Level::Info, "Configuración automática de proxy".into(), vec!["Un archivo externo decide por dónde navegás".into()]);
        }
    }
    result.complete = problems.is_empty();
    result.status = "Defender, exclusiones, hosts y proxy".into();
    for problem in problems {
        result.status.push_str(&format!(" · {problem}"));
    }
    result
}

fn browser_policies() -> Source {
    let mut result = Source::new("Políticas de navegador");
    let mut checked = 0;
    let mut seen = std::collections::HashSet::new();
    let mut failures = 0;
    let browsers = [
        ("Chrome", r"Software\Policies\Google\Chrome"),
        ("Edge", r"Software\Policies\Microsoft\Edge"),
        ("Brave", r"Software\Policies\BraveSoftware\Brave"),
    ];
    for (hive, view, label) in registry_roots() {
        let root = RegKey::predef(hive);
        for (browser, path) in browsers {
            let key = match root.open_subkey_with_flags(path, KEY_READ | view) {
                Ok(key) => key,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    checked += 1;
                    continue;
                }
                Err(_) => {
                    failures += 1;
                    continue;
                }
            };
            checked += 1;
            for (policy, description) in [
                (
                    "ExtensionInstallForcelist",
                    "Instalación forzada de extensiones",
                ),
                (
                    "RestoreOnStartupURLs",
                    "Direcciones de inicio administradas",
                ),
                ("HomepageLocation", "Página de inicio administrada"),
                ("ProxyServer", "Servidor proxy administrado"),
                (
                    "ProxyPacUrl",
                    "Configuración automática de proxy administrada",
                ),
            ] {
                let exists = match key.get_raw_value(policy) {
                    Ok(_) => true,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        match key.open_subkey(policy) {
                            Ok(subkey) => subkey.enum_values().next().is_some(),
                            Err(error) if error.kind() == io::ErrorKind::NotFound => false,
                            Err(_) => {
                                failures += 1;
                                false
                            }
                        }
                    }
                    Err(_) => {
                        failures += 1;
                        false
                    }
                };
                let scope = if hive == HKEY_CURRENT_USER {
                    "Usuario"
                } else {
                    "Equipo"
                };
                if exists && seen.insert((scope, browser, policy)) {
                    result.add(
                        Level::Info,
                        format!("{browser} · {label} · {policy}"),
                        vec![description.into()],
                    );
                }
            }
        }
    }
    result.complete = failures == 0;
    result.status = format!("{checked} rutas de políticas comprobadas · {failures} errores");
    result
}

/// Lo que ejecuta una tarea, en una línea. Vacío si no abre un programa.
pub(crate) fn task_commands(xml: &str) -> String {
    let Ok(doc) = Document::parse(xml) else {
        return String::new();
    };
    let Some(actions) = child(doc.root_element(), "Actions") else {
        return String::new();
    };
    let commands: Vec<String> = actions
        .children()
        .filter(|node| node.has_tag_name("Exec"))
        .map(|action| format!("{} {}", text(action, "Command"), text(action, "Arguments")).trim().to_owned())
        .collect();
    commands.join(" ; ")
}

pub(crate) fn task_signals(xml: &str) -> Vec<String> {
    let Ok(doc) = Document::parse(xml) else {
        return Vec::new();
    };
    let Some(actions) = child(doc.root_element(), "Actions") else {
        return Vec::new();
    };
    let mut findings = Vec::new();
    for action in actions.children().filter(|node| node.has_tag_name("Exec")) {
        let command = format!("{} {}", text(action, "Command"), text(action, "Arguments"));
        for signal in signals(&command, true) {
            if !findings.contains(&signal) {
                findings.push(signal);
            }
        }
    }
    findings
}

fn tasks() -> Source {
    let mut result = Source::new("Tareas programadas");
    match registered_tasks() {
        Ok((tasks, failures)) => {
            let total = tasks.len();
            for (path, xml) in tasks {
                result.add(Level::Review, safe_label(&path), task_signals(&xml));
            }
            result.complete = failures == 0;
            result.status = format!("{total} tareas habilitadas · {failures} errores de lectura");
            result
        }
        Err(error) => result.unavailable(format!("Programador de tareas inaccesible ({error})")),
    }
}

struct TaskApartment;
impl Drop for TaskApartment {
    fn drop(&mut self) {
        unsafe { CoUninitialize() };
    }
}

pub(crate) fn with_task_service<T>(
    work: impl FnOnce(&ITaskService) -> windows::core::Result<T>,
) -> windows::core::Result<T> {
    unsafe {
        CoInitializeEx(None, COINIT_MULTITHREADED).ok()?;
        let _apartment = TaskApartment;
        let service: ITaskService = CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER)?;
        let empty = VARIANT::default();
        service.Connect(&empty, &empty, &empty, &empty)?;
        work(&service)
    }
}

type TaskInventory = (Vec<(String, String)>, usize);

pub(crate) fn registered_tasks() -> windows::core::Result<TaskInventory> {
    with_task_service(|service| unsafe {
        let mut pending: Vec<ITaskFolder> = vec![service.GetFolder(&BSTR::from(r"\"))?];
        let (mut records, mut failures) = (Vec::new(), 0);
        while let Some(folder) = pending.pop() {
            match folder
                .GetFolders(0)
                .and_then(|children| Ok((children.Count()?, children)))
            {
                Ok((count, children)) => {
                    for index in 1..=count {
                        match children.get_Item(&VARIANT::from(index)) {
                            Ok(child) => pending.push(child),
                            Err(_) => failures += 1,
                        }
                    }
                }
                Err(_) => failures += 1,
            }
            match folder
                .GetTasks(1)
                .and_then(|tasks| Ok((tasks.Count()?, tasks)))
            {
                Ok((count, tasks)) => {
                    for index in 1..=count {
                        let data = tasks.get_Item(&VARIANT::from(index)).and_then(|task| {
                            if task.Enabled()?.0 == 0 {
                                Ok(None)
                            } else {
                                Ok(Some((task.Path()?, task.Xml()?)))
                            }
                        });
                        match data {
                            Ok(Some((path, xml))) => {
                                records.push((path.to_string(), xml.to_string()));
                            }
                            Ok(None) => {}
                            Err(_) => failures += 1,
                        }
                    }
                }
                Err(_) => failures += 1,
            }
        }
        Ok((records, failures))
    })
}

#[derive(Clone, Copy)]
enum EventKind {
    Defender,
    Process,
    Script,
    DriverIntegrity,
}

#[derive(Clone, Copy)]
struct Log {
    name: &'static str,
    path: &'static str,
    ids: &'static [u32],
    kind: EventKind,
}

const EVENT_LOGS: [Log; 5] = [
    Log {
        name: "Microsoft Defender",
        path: "Microsoft-Windows-Windows Defender/Operational",
        ids: &[1116, 1117, 1118, 1119],
        kind: EventKind::Defender,
    },
    Log {
        name: "Seguridad de Windows",
        path: "Security",
        ids: &[4688],
        kind: EventKind::Process,
    },
    Log {
        name: "Sysmon",
        path: "Microsoft-Windows-Sysmon/Operational",
        ids: &[1],
        kind: EventKind::Process,
    },
    Log {
        name: "Windows PowerShell",
        path: "Microsoft-Windows-PowerShell/Operational",
        ids: &[4104],
        kind: EventKind::Script,
    },
    Log {
        name: "PowerShell 7",
        path: "PowerShellCore/Operational",
        ids: &[4104],
        kind: EventKind::Script,
    },
];

pub(crate) fn driver_events() -> Source {
    events(Log {
        name: "Integridad de código de Windows",
        path: "Microsoft-Windows-CodeIntegrity/Operational",
        ids: &[3023, 3036, 3076, 3077],
        kind: EventKind::DriverIntegrity,
    })
}

fn events(log: Log) -> Source {
    let mut result = Source::new(log.name);
    let ids = log
        .ids
        .iter()
        .map(|id| format!("EventID={id}"))
        .collect::<Vec<_>>()
        .join(" or ");
    let query = format!(
        "*[System[({ids}) and TimeCreated[timediff(@SystemTime) <= {}]]]",
        DAYS * 86_400_000
    );
    let mut missing = 0;
    let collection = native::visit_events(log.path, &query, EVENT_LIMIT, |xml| {
        match parse_event(xml, log.kind) {
            Ok(Some(finding)) => result.findings.push(finding),
            Ok(None) => {}
            Err(()) => missing += 1,
        }
    });
    let status = match collection {
        Ok((count, failures)) => {
            let mut status = format!("{count} eventos en {DAYS} días");
            if count == EVENT_LIMIT {
                status.push_str(&format!(" · límite de {EVENT_LIMIT} recientes"));
            }
            if failures != 0 {
                status.push_str(&format!(" · {failures} errores de lectura"));
            }
            if missing != 0 {
                status.push_str(&format!(" · {missing} sin campos disponibles"));
            }
            result.complete = failures == 0 && missing == 0 && count < EVENT_LIMIT;
            status
        }
        Err(error) => {
            return result.unavailable(match error.raw_os_error() {
                Some(5) => "Acceso denegado · requiere permisos de administrador".into(),
                Some(15007) => "Canal de eventos ausente".into(),
                _ => format!("No se pudo consultar el canal ({error})"),
            });
        }
    };
    result.status = status;
    result
}

fn child<'node, 'input>(node: Node<'node, 'input>, name: &str) -> Option<Node<'node, 'input>> {
    node.children().find(|child| child.has_tag_name(name))
}

fn text<'node>(node: Node<'node, '_>, name: &str) -> &'node str {
    child(node, name)
        .and_then(|child| child.text())
        .unwrap_or_default()
}

fn parse_event(xml: &str, kind: EventKind) -> Result<Option<Finding>, ()> {
    let doc = Document::parse(xml).map_err(|_| ())?;
    let root = doc.root_element();
    let system = child(root, "System").ok_or(())?;
    let event_id = text(system, "EventID").parse::<u32>().map_err(|_| ())?;
    let data = child(root, "EventData").ok_or(())?;
    let field = |name: &str| {
        data.children()
            .find(|node| node.attribute("Name") == Some(name))
            .and_then(|node| node.text())
            .unwrap_or("")
    };
    let (level, signals) = match kind {
        EventKind::Defender => {
            let threat = field("Threat Name");
            let name = if DEFENDER_NAME.is_match(threat) {
                threat
            } else {
                "una amenaza"
            };
            let (level, action) = match event_id {
                1116 => (Level::Detection, "Defender detectó"),
                1117 if field("Action ID") == "2"
                    || field("Action Name").eq_ignore_ascii_case("Quarantine") =>
                {
                    (Level::Action, "Defender registró la cuarentena de")
                }
                1117 => (Level::Action, "Defender registró una acción sobre"),
                _ => (
                    Level::Detection,
                    "Defender informó un error al actuar sobre",
                ),
            };
            (level, vec![format!("{action} {name}")])
        }
        EventKind::Process => {
            let command = field("CommandLine");
            if command.trim().is_empty() {
                return Err(());
            }
            let parent = field(if event_id == 1 {
                "ParentImage"
            } else {
                "ParentProcessName"
            });
            if !parent
                .rsplit(['\\', '/'])
                .next()
                .is_some_and(|name| name.eq_ignore_ascii_case("explorer.exe"))
            {
                return Ok(None);
            }
            let mut detected = signals(command, false);
            if !detected.is_empty() {
                detected.push("Proceso iniciado por Explorer".into());
            }
            (Level::Review, detected)
        }
        EventKind::Script => (Level::Review, signals(field("ScriptBlockText"), false)),
        EventKind::DriverIntegrity => {
            let path = ["FileNameBuffer", "FileName", "ImageName", "DriverName"]
                .iter().find_map(|name| {
                    let value = field(name);
                    (!value.is_empty()).then_some(value)
                }).ok_or(())?;
            let filename = path.rsplit(['\\', '/']).next().unwrap_or_default();
            if !filename.to_ascii_lowercase().ends_with(".sys") { return Ok(None); }
            let (level, detail) = match event_id {
                3077 => (Level::Action, "Windows bloqueó este controlador por política"),
                3076 => (Level::Info, "La política habría bloqueado este controlador"),
                3036 => (Level::Review, "Windows registró la revocación del certificado"),
                _ => (Level::Review, "El controlador no cumplió los requisitos de App Control"),
            };
            (level, vec![format!("{detail} · {}", safe_label(filename))])
        }
    };
    if signals.is_empty() {
        return Ok(None);
    }
    let time = child(system, "TimeCreated")
        .and_then(|node| node.attribute("SystemTime"))
        .and_then(|stamp| DateTime::parse_from_rfc3339(stamp).ok())
        .map(|stamp| stamp.to_utc());
    let reference = match text(system, "EventRecordID").parse::<u64>() {
        Ok(id) => format!("Evento {event_id} · registro {id}"),
        Err(_) => format!("Evento {event_id}"),
    };
    Ok(Some(Finding {
        level,
        reference,
        time,
        signals,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_integrity_reports_driver_names_without_full_paths() {
        let xml = r#"<Event><System><EventID>3077</EventID><EventRecordID>42</EventRecordID></System><EventData><Data Name="FileNameBuffer">C:\private\sample.sys</Data></EventData></Event>"#;
        let item = parse_event(xml, EventKind::DriverIntegrity).unwrap().unwrap();
        assert_eq!(item.level, Level::Action);
        assert!(item.signals[0].contains("sample.sys"));
        assert!(!item.signals[0].contains("private"));
        assert!(parse_event(&xml.replace("sample.sys", "sample.exe"), EventKind::DriverIntegrity).unwrap().is_none());
    }

    #[test]
    fn clickfix_requires_context() {
        assert!(signals("powershell.exe -NoProfile Get-Date", false).is_empty());
        assert!(signals("curl.exe https://example.invalid/readme.txt", false).is_empty());
        assert_eq!(
            signals("powershell.exe -EncodedCommand SABpAA==", false).len(),
            1
        );
        assert!(
            !signals(
                "cmd.exe /c mshta.exe https://example.invalid/test.hta",
                false
            )
            .is_empty()
        );
        assert_eq!(signals(r"%TEMP%\sample.exe", true).len(), 1);
        assert!(signals(r"%LOCALAPPDATA%\Vendor\app.exe", true).is_empty());
    }

    #[test]
    fn xml_reports_the_signal_without_the_original_command() {
        let xml = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>4688</EventID><EventRecordID>521</EventRecordID><TimeCreated SystemTime="2026-12-20T12:00:00Z"/></System><EventData><Data Name="ParentProcessName">C:\Windows\explorer.exe</Data><Data Name="CommandLine">powershell.exe -EncodedCommand SABpAA== private-fixture-marker</Data></EventData></Event>"#;
        let finding = parse_event(xml, EventKind::Process).unwrap().unwrap();
        assert_eq!(finding.level, Level::Review);
        assert!(finding.reference.ends_with("521"));
        assert!(finding.time.is_some());
        let json = serde_json::to_string(&finding).unwrap();
        assert!(!json.contains("private-fixture-marker") && !json.contains("SABpAA"));
        assert!(
            parse_event(
                &xml.replace("explorer.exe", "services.exe"),
                EventKind::Process
            )
            .unwrap()
            .is_none()
        );
    }

    #[test]
    fn task_xml_reads_exec_actions_only() {
        let xml = r#"<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Actions><Exec><Command>%TEMP%\sample.exe</Command></Exec><ComHandler><Data>%TEMP%\irrelevant.exe</Data></ComHandler></Actions></Task>"#;
        assert_eq!(task_signals(xml).len(), 1);
    }
}
