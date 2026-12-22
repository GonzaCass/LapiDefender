//! Puntos de arranque menos visibles que Run y las tareas. Solo lectura: las reparaciones viven en `repair`.
use std::{io, path::Path};

use windows::{
    Win32::{
        Storage::FileSystem::WIN32_FIND_DATAW,
        System::{
            Com::{
                CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
                CoSetProxyBlanket, CoUninitialize, EOAC_NONE, IPersistFile,
                RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, STGM_READ,
            },
            Rpc::{RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE},
            Variant::{VARIANT, VT_BSTR},
            Wmi::{
                IWbemLocator, WBEM_FLAG_CONNECT_USE_MAX_WAIT, WBEM_FLAG_FORWARD_ONLY,
                WBEM_FLAG_RETURN_IMMEDIATELY, WbemLocator,
            },
        },
        UI::Shell::{IShellLinkW, SLGP_RAWPATH, ShellLink},
    },
    core::{BSTR, HSTRING, Interface, PCWSTR, w},
};
use windows_sys::Win32::UI::Shell::{FOLDERID_CommonStartup, FOLDERID_Startup};
use winreg::{RegKey, enums::*};

use crate::native;

pub const WINLOGON: &str = r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon";
pub const DEBUGGERS: [&str; 2] = [
    r"Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
    r"Software\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
];
pub const SERVICES: &str = r"SYSTEM\CurrentControlSet\Services";
const DEFENDER: &str = r"SOFTWARE\Microsoft\Windows Defender";

struct Apartment;
impl Drop for Apartment {
    fn drop(&mut self) {
        unsafe { CoUninitialize() };
    }
}

fn apartment() -> windows::core::Result<Apartment> {
    unsafe { CoInitializeEx(None, COINIT_MULTITHREADED).ok()? };
    Ok(Apartment)
}

pub struct StartupFile {
    /// `true` si está en la carpeta Inicio de todos los usuarios.
    pub common: bool,
    pub name: String,
    pub command: String,
}

fn shortcut(path: &Path) -> windows::core::Result<String> {
    unsafe {
        let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
        link.cast::<IPersistFile>()?
            .Load(&HSTRING::from(path), STGM_READ)?;
        let (mut target, mut args) = ([0u16; 1024], [0u16; 4096]);
        link.GetPath(&mut target, &mut WIN32_FIND_DATAW::default(), SLGP_RAWPATH.0 as u32)?;
        link.GetArguments(&mut args)?;
        let text = |buffer: &[u16]| {
            let end = buffer.iter().position(|ch| *ch == 0).unwrap_or(buffer.len());
            String::from_utf16_lossy(&buffer[..end])
        };
        Ok(format!("{} {}", text(&target), text(&args)))
    }
}

/// El mismo interruptor que usa el Administrador de tareas: no toca el archivo.
pub const STARTUP_FOLDER: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder";

/// Un primer byte impar significa apagado desde el Administrador de tareas o desde Reparaciones.
fn switched_off(state: &[u8]) -> bool {
    state.first().is_some_and(|flag| flag & 1 == 1)
}

/// Archivos encendidos de las dos carpetas Inicio y la cantidad que no se pudo leer.
pub fn startup_files() -> (Vec<StartupFile>, usize) {
    let _apartment = apartment();
    let (mut files, mut failures) = (Vec::new(), 0);
    for (common, id) in [(false, FOLDERID_Startup), (true, FOLDERID_CommonStartup)] {
        let Ok(entries) = native::known_folder(&id).and_then(std::fs::read_dir) else {
            failures += 1;
            continue;
        };
        let approved = RegKey::predef(if common { HKEY_LOCAL_MACHINE } else { HKEY_CURRENT_USER })
            .open_subkey(STARTUP_FOLDER);
        for entry in entries.filter_map(Result::ok) {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            if approved.as_ref().is_ok_and(|key| key.get_raw_value(&name).is_ok_and(|value| switched_off(&value.bytes))) {
                continue;
            }
            let path = entry.path();
            let command = if name.to_ascii_lowercase().ends_with(".lnk") {
                match shortcut(&path) {
                    Ok(command) => command,
                    Err(_) => {
                        failures += 1;
                        continue;
                    }
                }
            } else {
                path.to_string_lossy().into_owned()
            };
            files.push(StartupFile { common, name, command });
        }
    }
    (files, failures)
}

pub struct Service {
    pub name: String,
    pub image: String,
    pub start: u32,
}

/// Servicios de usuario habilitados. No incluye controladores.
pub fn services() -> io::Result<Vec<Service>> {
    let root = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(SERVICES)?;
    Ok(root
        .enum_keys()
        .filter_map(Result::ok)
        .filter_map(|name| {
            let key = root.open_subkey(&name).ok()?;
            let kind: u32 = key.get_value("Type").ok()?;
            let start: u32 = key.get_value("Start").ok()?;
            let image: String = key.get_value("ImagePath").ok()?;
            (kind & 0x30 != 0 && start < 4).then_some(Service { name, image, start })
        })
        .collect())
}

pub struct Debugger {
    pub key: String,
    pub program: String,
    pub command: String,
}

pub fn debuggers() -> Vec<Debugger> {
    let machine = RegKey::predef(HKEY_LOCAL_MACHINE);
    let mut found: Vec<Debugger> = Vec::new();
    for root_path in DEBUGGERS {
        let Ok(root) = machine.open_subkey(root_path) else {
            continue;
        };
        for program in root.enum_keys().filter_map(Result::ok) {
            if let Ok(command) = root
                .open_subkey(&program)
                .and_then(|key| key.get_value::<String, _>("Debugger"))
                // Windows comparte esta clave entre 32 y 64 bits.
                && !found.iter().any(|item| item.program == program && item.command == command)
            {
                found.push(Debugger { key: format!(r"{root_path}\{program}"), program, command });
            }
        }
    }
    found
}

/// Reemplazos del escritorio de Windows: (es del equipo, valor, comando).
pub fn winlogon() -> Vec<(bool, &'static str, String)> {
    let mut found = Vec::new();
    for (hive, machine) in [(HKEY_CURRENT_USER, false), (HKEY_LOCAL_MACHINE, true)] {
        let Ok(key) = RegKey::predef(hive).open_subkey(WINLOGON) else {
            continue;
        };
        for name in ["Shell", "Userinit"] {
            if let Ok(command) = key.get_value::<String, _>(name)
                && !(machine && usual_logon(name, &command))
            {
                found.push((machine, name, command));
            }
        }
    }
    found
}

fn usual_logon(name: &str, command: &str) -> bool {
    let command = command.trim().trim_end_matches(',').trim_end().to_ascii_lowercase();
    if name == "Shell" {
        return command == "explorer.exe";
    }
    native::windows_dir().is_ok_and(|windows| {
        command == format!(r"{}\system32\userinit.exe", windows.to_string_lossy().to_ascii_lowercase())
    }) || command == "userinit.exe"
}

/// Consumidores WMI que ejecutan programas o scripts: (nombre, comando).
pub fn wmi_consumers() -> windows::core::Result<Vec<(String, String)>> {
    let _apartment = apartment()?;
    unsafe {
        let locator: IWbemLocator = CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER)?;
        let empty = BSTR::new();
        let service = locator.ConnectServer(
            &BSTR::from(r"root\subscription"),
            &empty,
            &empty,
            &empty,
            WBEM_FLAG_CONNECT_USE_MAX_WAIT.0,
            &empty,
            None,
        )?;
        CoSetProxyBlanket(
            &service,
            RPC_C_AUTHN_WINNT,
            RPC_C_AUTHZ_NONE,
            None,
            RPC_C_AUTHN_LEVEL_CALL,
            RPC_C_IMP_LEVEL_IMPERSONATE,
            None,
            EOAC_NONE,
        )?;
        let mut found = Vec::new();
        for (class, field) in [
            ("CommandLineEventConsumer", w!("CommandLineTemplate")),
            ("ActiveScriptEventConsumer", w!("ScriptFileName")),
        ] {
            let rows = service.ExecQuery(
                &BSTR::from("WQL"),
                &BSTR::from(format!("SELECT * FROM {class}")),
                WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
                None,
            )?;
            loop {
                let (mut row, mut count) = ([None], 0);
                rows.Next(10_000, &mut row, &mut count).ok()?;
                let [Some(item)] = row else { break };
                let text = |name: PCWSTR| {
                    let mut value = VARIANT::default();
                    if item.Get(name, 0, &mut value, None, None).is_err() {
                        return String::new();
                    }
                    let inner = &value.Anonymous.Anonymous;
                    if inner.vt == VT_BSTR { inner.Anonymous.bstrVal.to_string() } else { String::new() }
                };
                found.push((text(w!("Name")), text(field)));
            }
        }
        Ok(found)
    }
}

/// Sitios que el malware suele tapar en el archivo hosts para que no te puedas defender.
const DEFENSES: &[&str] = &[
    "virustotal.com", "malwarebytes.com", "kaspersky.com", "eset.com", "avast.com", "avg.com", "bitdefender.com",
    "mcafee.com", "norton.com", "sophos.com", "trendmicro.com", "drweb.com", "windowsupdate.com", "update.microsoft.com",
    "wdcp.microsoft.com", "bleepingcomputer.com",
];

pub fn blocked_sites(hosts: &str) -> Vec<&'static str> {
    let mut found: Vec<&'static str> = Vec::new();
    for line in hosts.lines() {
        let line = line.split('#').next().unwrap_or_default();
        for host in line.split_whitespace().skip(1) {
            let host = host.trim_end_matches('.').to_ascii_lowercase();
            if let Some(site) = DEFENSES
                .iter()
                .find(|site| host == **site || host.strip_suffix(**site).is_some_and(|rest| rest.ends_with('.')))
                && !found.contains(site)
            {
                found.push(site);
            }
        }
    }
    found
}

pub fn hosts_blocks() -> io::Result<Vec<&'static str>> {
    match std::fs::read(native::windows_dir()?.join(r"System32\drivers\etc\hosts")) {
        Ok(bytes) => Ok(blocked_sites(&String::from_utf8_lossy(&bytes))),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(error),
    }
}

/// `true` si la protección en tiempo real está apagada, a mano o por política.
pub fn realtime_off() -> bool {
    let machine = RegKey::predef(HKEY_LOCAL_MACHINE);
    [DEFENDER, r"SOFTWARE\Policies\Microsoft\Windows Defender"].iter().any(|root| {
        machine
            .open_subkey(format!(r"{root}\Real-Time Protection"))
            .and_then(|key| key.get_value::<u32, _>("DisableRealtimeMonitoring"))
            .is_ok_and(|value| value == 1)
    })
}

/// Carpetas, archivos y programas que Defender no revisa.
pub fn exclusions() -> io::Result<Vec<String>> {
    let machine = RegKey::predef(HKEY_LOCAL_MACHINE);
    let mut found = Vec::new();
    for kind in ["Paths", "Processes", "Extensions"] {
        match machine.open_subkey(format!(r"{DEFENDER}\Exclusions\{kind}")) {
            Ok(key) => found.extend(key.enum_values().filter_map(Result::ok).map(|(name, _)| name)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_startup_items_already_switched_off() {
        assert!(switched_off(&[3, 0, 0]) && switched_off(&[1]));
        assert!(!switched_off(&[2, 0, 0]) && !switched_off(&[]));
    }

    #[test]
    fn hosts_only_reports_blocked_defenses() {
        let hosts = "# 0.0.0.0 www.eset.com\r\n127.0.0.1 localhost\n0.0.0.0 www.virustotal.com # nota\n0.0.0.0 noeset.com ads.example\n";
        assert_eq!(blocked_sites(hosts), ["virustotal.com"]);
    }

    #[test]
    fn logon_defaults_are_not_reported() {
        assert!(usual_logon("Shell", "Explorer.exe"));
        assert!(!usual_logon("Shell", r"explorer.exe,C:\x\a.exe"));
        let userinit = native::windows_dir().unwrap().join(r"system32\userinit.exe");
        assert!(usual_logon("Userinit", &format!("{},", userinit.display())));
        assert!(!usual_logon("Userinit", r"C:\x\a.exe"));
    }
}
