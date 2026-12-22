#![windows_subsystem = "windows"]

mod audit;
mod definitions;
mod gui;
mod icon_grid;
mod integrity;
mod native;
mod offline;
mod persistence;
mod quarantine;
mod repair;
mod rules;
mod scan;
mod shellmenu;
mod signatures;
mod snapshot;
mod updater;
mod virustotal;

use std::{io::Write, path::PathBuf, process::ExitCode};

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    // `--elevado` lo agrega LapiDefender al reabrirse con permisos de administrador.
    // `--escanear <ruta>` lo usa el clic derecho del Explorador para abrir la ventana con ese análisis.
    let gui_flag = |arg: &std::ffi::OsString| arg == gui::ELEVATED_FLAG || arg == shellmenu::SCAN_FLAG;
    if args.is_empty() || args.first().is_some_and(gui_flag) {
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
        [command] if command == "reparaciones" => serde_json::to_string_pretty(&repair::options().map_err(|error| error.to_string())?),
        [command] if command == "foto" => serde_json::to_string_pretty(&snapshot::take().map_err(|error| error.to_string())?),
        [command] if command == "cambios" => serde_json::to_string_pretty(&snapshot::compare_latest().map_err(|error| error.to_string())?),
        [command] if command == "integridad" => serde_json::to_string_pretty(&integrity::run()),
        [command, path] if command == "recuperacion" || command == "recuperacion-efi" => {
            let mode = if command == "recuperacion" { offline::Mode::Windows } else { offline::Mode::Efi };
            let report = offline::inspect(&PathBuf::from(path), mode).map_err(|error| error.to_string())?;
            serde_json::to_string_pretty(&report)
        }
        [command] if command == "analizar" =>
            serde_json::to_string_pretty(&scan::run(&scan::Target::Quick, &scan::Progress::default())?),
        [command, path] if command == "analizar" => {
            let target = if path == "--completo" { scan::Target::Full } else { scan::Target::Paths(vec![PathBuf::from(path)]) };
            serde_json::to_string_pretty(&scan::run(&target, &scan::Progress::default())?)
        }
        [command] if command == "firmas" => {
            let _ = definitions::snapshot();
            let automatic = definitions::status();
            serde_json::to_string_pretty(&serde_json::json!({
                "sha256": signatures::HASHES.len() + automatic.additional_hashes, "heuristicasPe": signatures::HEURISTIC_COUNT,
                "fuentes": ["ESET Research", "Microsoft Threat Intelligence"],
                "reglasYara": rules::bundled_count(),
                "reglasYaraLocales": rules::local().ok().map(|local| local.as_ref().map_or(0, rules::Rules::count)),
                "actualizacionAutomatica": automatic,
            }))
        }
        [command] if command == "licencias" => return Ok(format!("{}\n\nNotatin\n{}\n\nBoreal\n{}\n\nureq\n{}", signatures::ESET_NOTICE, signatures::NOTATIN_NOTICE, rules::NOTICE, definitions::HTTP_NOTICE)),
        [command] if command == "--help" || command == "-h" => return Ok("LapiDefender\n  Sin argumentos            Abrir la interfaz\n  analizar [ruta]           Analizar desde Rust y devolver JSON\n  analizar --completo       Analizar discos fijos\n  diagnostico --json        Revisar persistencia y registros\n  reparaciones              Ver qué se puede reparar, sin cambiar nada\n  foto                      Guardar cómo está el sistema ahora\n  cambios                   Comparar el sistema con la última foto\n  integridad                Revisar memoria y controladores\n  recuperacion <ruta>       Revisar otra instalación de Windows\n  recuperacion-efi <ruta>   Revisar un volumen EFI montado\n  firmas                    Ver las firmas locales\n  licencias                 Ver avisos de terceros".into()),
        _ => return Err("Argumento inválido. Usá --help.".into()),
    };
    json.map_err(|error| error.to_string())
}
