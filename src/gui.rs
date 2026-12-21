//! Ventana de LapiDefender: WebView (tao + wry) con la interfaz retro de `ui/` y comandos IPC.
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex, atomic::Ordering::Relaxed},
};

use serde::Deserialize;
use serde_json::{Value, json};
use tao::{
    dpi::LogicalSize,
    event::{Event, WindowEvent},
    event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy},
    platform::windows::WindowExtWindows,
    window::{Icon, ResizeDirection, WindowBuilder},
};
use wry::{WebViewBuilder, http};

use crate::{
    audit, definitions, icon_grid, integrity, native, offline, quarantine, repair, rules,
    scan::{self, Detection, Progress, Target},
    signatures, updater,
};

const INDEX: &str = include_str!("../ui/index.html");
const STYLE: &str = include_str!("../ui/style.css");
const SCRIPT: &str = include_str!("../ui/app.js");

/// Páginas que la guía de "me robaron la cuenta" puede abrir. Solo estas, nunca una URL arbitraria.
const LINKS: &[(&str, &str)] = &[
    ("google", "https://myaccount.google.com/device-activity"),
    ("microsoft", "https://account.microsoft.com/security"),
    ("instagram", "https://accountscenter.instagram.com/password_and_security/"),
    ("facebook", "https://accountscenter.facebook.com/password_and_security/"),
    ("steam", "https://store.steampowered.com/twofactor/manage"),
    ("discord", "https://support.discord.com/hc/es/articles/24045364017047"),
    ("pwned", "https://haveibeenpwned.com/"),
    ("clickfix", "https://www.microsoft.com/en-us/security/blog/2025/08/21/think-before-you-clickfix-analyzing-the-clickfix-social-engineering-technique/"),
    ("repo", "https://github.com/GonzaCass/LapiDefender"),
];

enum UserEvent {
    Reply(String),
    Window(String),
    Exit,
}

#[derive(Deserialize)]
#[serde(tag = "cmd", content = "payload")]
enum Command {
    Overview,
    DefinitionStatus,
    StartScan { mode: String, path: Option<String> },
    ScanStatus,
    CancelScan,
    Isolate { indices: Vec<usize> },
    Audit,
    Integrity,
    OfflineInspect { mode: String, path: PathBuf },
    OfflineIsolate { id: uuid::Uuid },
    RepairList,
    ApplyRepair { id: uuid::Uuid },
    UndoRepair { id: uuid::Uuid },
    ImportSignatures,
    ImportRules,
    ClearRules,
    VaultList,
    Restore { id: uuid::Uuid },
    PickPath { folder: bool },
    OpenLink { key: String },
    OpenVault,
    RelaunchAdmin,
    SetAdminPrompt { enabled: bool },
    CheckUpdate,
    InstallUpdate { url: String },
}

#[derive(Deserialize)]
struct Incoming {
    id: u64,
    #[serde(flatten)]
    command: Command,
}

/// Análisis en curso y el último resultado (para poner en cuarentena por índice).
#[derive(Default)]
struct State {
    progress: Option<Arc<Progress>>,
    running: bool,
    mode: &'static str,
    started: Option<std::time::Instant>,
    finished: Option<Value>,
    detections: Vec<Detection>,
    repairs: HashMap<uuid::Uuid, repair::Change>,
    offline_approvals: HashMap<uuid::Uuid, offline::Approval>,
}

static STATE: Mutex<Option<State>> = Mutex::new(None);

fn with_state<R>(f: impl FnOnce(&mut State) -> R) -> R {
    let mut guard = STATE.lock().unwrap_or_else(|poison| poison.into_inner());
    f(guard.get_or_insert_with(State::default))
}

pub const ELEVATED_FLAG: &str = "--elevado";

fn app_data() -> PathBuf {
    native::known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_LocalAppData)
        .unwrap_or_else(|_| std::env::temp_dir())
        .join("LapiDefender")
}

/// Pedir admin al abrir está activado salvo que el usuario lo apague en Ajustes.
fn admin_prompt_enabled() -> bool {
    !app_data().join("no-admin-prompt").exists()
}

fn set_admin_prompt(enabled: bool) -> Result<(), String> {
    let marker = app_data().join("no-admin-prompt");
    if enabled {
        match std::fs::remove_file(&marker) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error.to_string()),
            _ => Ok(()),
        }
    } else {
        std::fs::create_dir_all(app_data()).map_err(|e| e.to_string())?;
        std::fs::write(&marker, b"").map_err(|e| e.to_string())
    }
}

fn relaunch_elevated() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    shell_open(&exe.to_string_lossy(), "runas", Some(ELEVATED_FLAG))
}

fn is_admin() -> bool {
    unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0 }
}

fn shell_open(target: &str, verb: &str, args: Option<&str>) -> Result<(), String> {
    use windows_sys::Win32::UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_SHOWNORMAL};
    let verb = native::wide(verb);
    let file = native::wide(target);
    let params = args.map(native::wide);
    let result = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            params.as_ref().map_or(std::ptr::null(), |p| p.as_ptr()),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    } as isize;
    if result > 32 { Ok(()) } else { Err("Windows no pudo abrirlo (o se canceló el permiso).".into()) }
}

fn dispatch(command: Command, proxy: &EventLoopProxy<UserEvent>) -> Result<Value, String> {
    match command {
        Command::Overview => {
            let vault = quarantine::list().map(|items| items.len()).unwrap_or(0);
            let automatic = definitions::status();
            Ok(json!({
                "version": updater::CURRENT_VERSION,
                "admin": is_admin(),
                "adminPrompt": admin_prompt_enabled(),
                "hashes": signatures::HASHES.len(),
                "importedHashes": signatures::local().ok().map(|database| database.count()),
                "bundledRules": rules::bundled_count(),
                "localRules": rules::local().ok().map(|local| local.as_ref().map_or(0, rules::Rules::count)),
                "heuristics": signatures::HEURISTIC_COUNT,
                "vault": vault,
                "automatic": automatic,
            }))
        }
        Command::DefinitionStatus => Ok(json!(definitions::status())),
        Command::StartScan { mode, path } => {
            let target = match mode.as_str() {
                "quick" => Target::Quick,
                "full" => Target::Full,
                "path" => Target::Path(PathBuf::from(path.ok_or("Elegí una carpeta o un archivo.")?)),
                _ => return Err("Modo de análisis desconocido.".into()),
            };
            let progress = Arc::new(Progress::default());
            let busy = with_state(|state| {
                if state.running {
                    return true;
                }
                state.running = true;
                state.progress = Some(progress.clone());
                state.mode = target.title();
                state.started = Some(std::time::Instant::now());
                state.finished = None;
                false
            });
            if busy {
                return Err("Ya hay un análisis en curso.".into());
            }
            std::thread::spawn(move || {
                let outcome = scan::run(&target, &progress);
                with_state(|state| {
                    state.running = false;
                    state.finished = Some(match outcome {
                        Ok(result) => {
                            state.detections = result.detections.clone();
                            json!({ "ok": true, "result": result })
                        }
                        Err(error) => json!({ "ok": false, "error": error }),
                    });
                });
            });
            Ok(json!({ "started": true }))
        }
        Command::ScanStatus => Ok(with_state(|state| {
            let counts = state.progress.as_ref().map(|progress| progress.counts());
            json!({
                "running": state.running,
                "mode": state.mode,
                "elapsed": state.started.map(|start| start.elapsed().as_secs_f64()).unwrap_or(0.0),
                "counts": counts,
                "finished": state.finished.take(),
            })
        })),
        Command::CancelScan => {
            with_state(|state| {
                if let Some(progress) = &state.progress {
                    progress.cancelled.store(true, Relaxed);
                }
            });
            Ok(json!({ "cancelled": true }))
        }
        Command::Isolate { indices } => {
            let chosen: Vec<Detection> = with_state(|state| {
                indices.iter().filter_map(|&i| state.detections.get(i).cloned()).collect()
            });
            let mut isolated = Vec::new();
            let mut failed = Vec::new();
            for detection in chosen {
                if !detection.confidence.can_isolate() {
                    failed.push(json!({ "path": detection.path, "error": "Es un indicio: revisalo a mano antes de borrarlo." }));
                    continue;
                }
                match quarantine::isolate(&detection) {
                    Ok(_) => isolated.push(detection.path),
                    Err(error) => failed.push(json!({ "path": detection.path, "error": error.to_string() })),
                }
            }
            Ok(json!({ "isolated": isolated, "failed": failed }))
        }
        Command::Audit => Ok(serde_json::to_value(audit::run()).map_err(|e| e.to_string())?),
        Command::Integrity => Ok(json!({ "sources": integrity::run() })),
        Command::OfflineInspect { mode, path } => {
            let mode = match mode.as_str() {
                "windows" => offline::Mode::Windows,
                "efi" => offline::Mode::Efi,
                _ => return Err("Modo de recuperación desconocido.".into()),
            };
            with_state(|state| state.offline_approvals.clear());
            let mut report = offline::inspect(&path, mode).map_err(|error| error.to_string())?;
            let approvals = with_state(|state| {
                state.offline_approvals.clear();
                report.findings.iter_mut().map(|finding| finding.approval.take().map(|approval| {
                    let id = uuid::Uuid::new_v4();
                    state.offline_approvals.insert(id, approval);
                    id
                })).collect::<Vec<_>>()
            });
            Ok(json!({ "report": report, "approvals": approvals }))
        }
        Command::OfflineIsolate { id } => {
            let approval = with_state(|state| state.offline_approvals.remove(&id))
                .ok_or("Volvé a analizar el volumen.")?;
            offline::isolate(&approval).map_err(|error| error.to_string())?;
            Ok(json!({ "isolated": true }))
        }
        Command::RepairList => {
            let choices = repair::options().map_err(|e| e.to_string())?;
            let backups = repair::backups().map_err(|e| e.to_string())?;
            let rows = with_state(|state| {
                state.repairs.clear();
                choices.into_iter().map(|choice| {
                    let id = uuid::Uuid::new_v4();
                    state.repairs.insert(id, choice.patch);
                    json!({ "id": id, "title": choice.title, "detail": choice.detail })
                }).collect::<Vec<_>>()
            });
            Ok(json!({ "choices": rows, "backups": backups }))
        }
        Command::ApplyRepair { id } => {
            let patch = with_state(|state| state.repairs.remove(&id)).ok_or("Actualizá la lista de reparaciones.")?;
            repair::apply(&patch).map_err(|e| e.to_string())?;
            Ok(json!({ "applied": true }))
        }
        Command::UndoRepair { id } => {
            repair::undo(id).map_err(|e| e.to_string())?;
            Ok(json!({ "undone": true }))
        }
        Command::ImportSignatures => {
            let file = rfd::FileDialog::new().set_title("Importar firmas SHA-256")
                .add_filter("Firmas SHA-256", &["hsb"]).pick_file();
            let count = file.as_deref().map(signatures::import_hsb).transpose().map_err(|e| e.to_string())?;
            Ok(json!({ "count": count }))
        }
        Command::ImportRules => {
            let file = rfd::FileDialog::new().set_title("Importar reglas YARA")
                .add_filter("Reglas YARA", &["yar", "yara"]).pick_file();
            let count = file.as_deref().map(rules::import).transpose().map_err(|error| error.to_string())?;
            Ok(json!({ "count": count }))
        }
        Command::ClearRules => {
            rules::clear().map_err(|error| error.to_string())?;
            Ok(json!({ "cleared": true }))
        }
        Command::VaultList => {
            let entries = quarantine::list().map_err(|e| e.to_string())?;
            let rows: Vec<Value> = entries
                .iter()
                .map(|entry| json!({ "entry": entry, "originalExists": entry.original_exists() }))
                .collect();
            Ok(json!(rows))
        }
        Command::Restore { id } => {
            quarantine::restore(id).map_err(|e| e.to_string())?;
            Ok(json!({ "restored": true }))
        }
        Command::PickPath { folder } => {
            let dialog = rfd::FileDialog::new().set_title("Elegí qué analizar");
            let picked = if folder { dialog.pick_folder() } else { dialog.pick_file() };
            Ok(json!({ "path": picked }))
        }
        Command::OpenLink { key } => {
            let url = LINKS
                .iter()
                .find(|(name, _)| *name == key)
                .map(|(_, url)| *url)
                .ok_or("Enlace no permitido.")?;
            shell_open(url, "open", None)?;
            Ok(json!({ "opened": true }))
        }
        Command::OpenVault => {
            let root = quarantine::root().map_err(|e| e.to_string())?;
            std::fs::create_dir_all(&root).map_err(|e| e.to_string())?;
            shell_open(&root.to_string_lossy(), "open", None)?;
            Ok(json!({ "opened": true }))
        }
        Command::SetAdminPrompt { enabled } => {
            set_admin_prompt(enabled)?;
            Ok(json!({ "adminPrompt": admin_prompt_enabled() }))
        }
        Command::RelaunchAdmin => {
            relaunch_elevated()?;
            let _ = proxy.send_event(UserEvent::Exit);
            Ok(json!({ "relaunched": true }))
        }
        Command::CheckUpdate => Ok(serde_json::to_value(updater::check()?).map_err(|e| e.to_string())?),
        Command::InstallUpdate { url } => {
            let message = updater::install(&url)?;
            let _ = proxy.send_event(UserEvent::Exit);
            Ok(json!({ "message": message }))
        }
    }
}

pub fn run() -> Result<(), String> {
    // Al abrirlo normal se ofrece el aviso de Windows para reabrir con permisos de administrador:
    // así se revisan carpetas del sistema, tareas de todos los usuarios y eventos de seguridad.
    // Si se cancela el aviso, sigue como usuario estándar.
    let elevated_launch = std::env::args().any(|arg| arg == ELEVATED_FLAG);
    if !is_admin() && !elevated_launch && admin_prompt_enabled() && relaunch_elevated().is_ok() {
        return Ok(());
    }
    // Datos de WebView2 separados por nivel de permisos, para que la instancia elevada no deje
    // archivos que después la normal no pueda abrir.
    let mut web_context = wry::WebContext::new(Some(
        app_data().join(if is_admin() { r"WebView2\admin" } else { r"WebView2\user" }),
    ));
    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();
    let (rgba, size) = icon_grid::icon_rgba(4);
    let window = WindowBuilder::new()
        .with_title("LapiDefender")
        .with_inner_size(LogicalSize::new(1180.0, 780.0))
        .with_min_inner_size(LogicalSize::new(900.0, 620.0))
        .with_window_icon(Icon::from_rgba(rgba, size, size).ok())
        .with_decorations(false)
        .with_theme(Some(tao::window::Theme::Dark))
        .build(&event_loop)
        .map_err(|e| e.to_string())?;
    let ipc_proxy = proxy.clone();
    let webview = WebViewBuilder::with_web_context(&mut web_context)
        .with_background_color((12, 10, 26, 255))
        .with_custom_protocol("lapidefender".into(), |_id, request| {
            let (mime, body) = match request.uri().path() {
                "/style.css" => ("text/css; charset=utf-8", STYLE),
                "/app.js" => ("application/javascript; charset=utf-8", SCRIPT),
                _ => ("text/html; charset=utf-8", INDEX),
            };
            http::Response::builder()
                .header(http::header::CONTENT_TYPE, mime)
                .body(body.as_bytes().to_vec().into())
                .unwrap()
        })
        .with_ipc_handler(move |request| {
            if request.uri().scheme_str() != Some("http") || request.uri().host() != Some("lapidefender.localhost") {
                return;
            }
            let raw = request.body().to_string();
            if let Some(action) = raw.strip_prefix("win:") {
                let _ = ipc_proxy.send_event(UserEvent::Window(action.to_string()));
                return;
            }
            let proxy = ipc_proxy.clone();
            std::thread::spawn(move || {
                let reply = match serde_json::from_str::<Incoming>(&raw) {
                    Ok(message) => match dispatch(message.command, &proxy) {
                        Ok(data) => json!({ "id": message.id, "ok": true, "data": data }),
                        Err(error) => json!({ "id": message.id, "ok": false, "error": error }),
                    },
                    Err(error) => json!({ "id": 0, "ok": false, "error": format!("Comando inválido: {error}") }),
                };
                let _ = proxy.send_event(UserEvent::Reply(reply.to_string()));
            });
        })
        .with_url("http://lapidefender.localhost/")
        .build(&window)
        .map_err(|e| e.to_string())?;
    let _ = window.hwnd();

    event_loop.run(move |event, _, flow| {
        *flow = ControlFlow::Wait;
        match event {
            Event::WindowEvent { event: WindowEvent::CloseRequested, .. } | Event::UserEvent(UserEvent::Exit) => {
                *flow = ControlFlow::Exit
            }
            Event::WindowEvent { event: WindowEvent::Resized(_), .. } => {
                let _ = webview.evaluate_script(&format!("window.__winState && window.__winState({})", window.is_maximized()));
            }
            Event::UserEvent(UserEvent::Reply(json)) => {
                let safe = json.replace('\u{2028}', "\\u2028").replace('\u{2029}', "\\u2029");
                let _ = webview.evaluate_script(&format!("window.__reply({safe})"));
            }
            Event::UserEvent(UserEvent::Window(action)) => {
                let resize = |direction| {
                    let _ = window.drag_resize_window(direction);
                };
                match action.as_str() {
                    "drag" => {
                        let _ = window.drag_window();
                    }
                    "min" => window.set_minimized(true),
                    "max" => window.set_maximized(!window.is_maximized()),
                    "close" => *flow = ControlFlow::Exit,
                    "n" => resize(ResizeDirection::North),
                    "s" => resize(ResizeDirection::South),
                    "e" => resize(ResizeDirection::East),
                    "w" => resize(ResizeDirection::West),
                    "ne" => resize(ResizeDirection::NorthEast),
                    "nw" => resize(ResizeDirection::NorthWest),
                    "se" => resize(ResizeDirection::SouthEast),
                    "sw" => resize(ResizeDirection::SouthWest),
                    _ => {}
                }
            }
            _ => {}
        }
    });
}
