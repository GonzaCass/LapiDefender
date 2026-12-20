#![windows_subsystem = "windows"]

mod audit;
mod gui;
mod icon_grid;
mod native;
mod quarantine;
mod scan;
mod signatures;
mod updater;

use std::{io::Write, path::PathBuf, process::ExitCode};

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.is_empty() {
        return match gui::run() {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                let title = native::wide("LapiDefender");
                let message = native::wide(format!("No se pudo iniciar la interfaz.\n{error}"));
                unsafe {
                    windows_sys::Win32::UI::WindowsAndMessaging::MessageBoxW(
                        std::ptr::null_mut(),
                        message.as_ptr(),
                        title.as_ptr(),
                        windows_sys::Win32::UI::WindowsAndMessaging::MB_ICONERROR,
                    );
                }
                ExitCode::FAILURE
            }
        };
    }
    // A redirected output handle takes precedence over attaching to a parent console.
    unsafe {
        use windows_sys::Win32::System::Console::*;
        let output = GetStdHandle(STD_OUTPUT_HANDLE);
        if output.is_null() || output == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
            AttachConsole(ATTACH_PARENT_PROCESS);
        }
    }
    let output = match command(&args) {
        Ok(output) => output,
        Err(error) => {
            let _ = writeln!(std::io::stderr(), "{error}");
            return ExitCode::FAILURE;
        }
    };
    if writeln!(std::io::stdout(), "{output}").is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn command(args: &[std::ffi::OsString]) -> Result<String, String> {
    let json = match args {
        [command] if command == "diagnostico" => serde_json::to_string_pretty(&audit::run()),
        [command, style] if command == "diagnostico" && style == "--json" =>
            serde_json::to_string_pretty(&audit::run()),
        [command] if command == "analizar" =>
            serde_json::to_string_pretty(&scan::run(&scan::Target::Quick, &scan::Progress::default())?),
        [command, path] if command == "analizar" => {
            let target = if path == "--completo" { scan::Target::Full } else { scan::Target::Path(PathBuf::from(path)) };
            serde_json::to_string_pretty(&scan::run(&target, &scan::Progress::default())?)
        }
        [command] if command == "firmas" => {
            serde_json::to_string_pretty(&serde_json::json!({
                "sha256": signatures::HASHES.len(), "heuristicasPe": signatures::HEURISTIC_COUNT,
                "fuente": "ESET Research",
            }))
        }
        [command] if command == "licencias" => return Ok(signatures::ESET_NOTICE.to_owned()),
        [command] if command == "--help" || command == "-h" => return Ok("LapiDefender\n  Sin argumentos            Abrir la interfaz\n  analizar [ruta]           Analizar desde Rust y devolver JSON\n  analizar --completo       Analizar discos fijos\n  diagnostico --json        Revisar persistencia y registros\n  firmas                    Ver las firmas locales\n  licencias                 Ver avisos de terceros".into()),
        _ => return Err("Argumento inválido. Usá --help.".into()),
    };
    json.map_err(|error| error.to_string())
}
