use std::{
    collections::BTreeMap,
    fs, io,
    mem::{size_of, zeroed},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use windows_sys::Win32::System::{
    Diagnostics::Debug::ReadProcessMemory,
    Memory::*,
    ProcessStatus::{K32EnumDeviceDrivers, K32GetDeviceDriverFileNameW},
    Threading::{OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ},
};
use winreg::{RegKey, enums::*};

use crate::{
    audit::{Level, Source, safe_label},
    native::{self, ProcessHandle},
    scan, signatures,
};

pub fn run() -> Vec<Source> {
    std::thread::scope(|scope| {
        let memory = scope.spawn(memory);
        let events = scope.spawn(crate::audit::driver_events);
        let drivers = drivers();
        vec![
            memory.join().unwrap_or_else(|_| {
                Source::new("Memoria de procesos").unavailable("Lectura interrumpida")
            }),
            drivers,
            events.join().unwrap_or_else(|_| {
                Source::new("Integridad de código de Windows").unavailable("Lectura interrumpida")
            }),
        ]
    })
}

fn memory() -> Source {
    let mut result = Source::new("Memoria de procesos");
    let processes = match native::process_entries() {
        Ok(processes) => processes,
        Err(error) => return result.unavailable(error.to_string()),
    };
    let expected = processes.len();
    let deadline = Instant::now() + Duration::from_secs(14);
    let (mut inspected, mut denied, mut limited, mut excluded) = (0, 0, 0, 0);
    for (pid, name) in processes {
        if Instant::now() >= deadline {
            break;
        }
        if pid <= 4
            || pid == std::process::id()
            || [
                "lsass.exe",
                "lsaiso.exe",
                "winlogon.exe",
                "logonui.exe",
                "credentialuibroker.exe",
            ]
            .iter()
            .any(|name_to_skip| name.eq_ignore_ascii_case(name_to_skip))
        {
            excluded += 1;
            continue;
        }
        let handle = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid) };
        if handle.is_null() {
            denied += 1;
            continue;
        }
        let (images, writable, partial) = inspect_memory(ProcessHandle(handle), deadline);
        inspected += 1;
        limited += usize::from(partial);
        let reference = format!("{} · PID {pid}", safe_label(&name));
        if images != 0 {
            result.add(
                Level::Review,
                reference,
                vec![format!(
                    "{images} regiones ejecutables privadas con cabecera PE. Requieren revisión."
                )],
            );
        } else if writable != 0 {
            result.add(Level::Info, reference, vec![if writable == 1 { "1 región privada escribible y ejecutable a la vez. También aparece en aplicaciones legítimas, como navegadores.".to_string() } else { format!("{writable} regiones privadas escribibles y ejecutables a la vez. También aparecen en aplicaciones legítimas, como navegadores.") }]);
        }
    }
    let remaining = expected.saturating_sub(inspected + denied + excluded);
    result.complete = denied + limited + remaining == 0;
    result.status = format!(
        "{inspected} procesos revisados · {denied} inaccesibles · {limited} parciales · {remaining} pendientes · {excluded} excluidos"
    );
    result
}

fn inspect_memory(handle: ProcessHandle, deadline: Instant) -> (usize, usize, bool) {
    let mut address = 0usize;
    let (mut images, mut writable, mut sampled, mut errors) = (0, 0, 0, false);
    for _ in 0..32_768 {
        if Instant::now() >= deadline {
            break;
        }
        let mut region: MEMORY_BASIC_INFORMATION = unsafe { zeroed() };
        let size = unsafe {
            VirtualQueryEx(
                handle.0,
                address as _,
                &mut region,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if size == 0 {
            // ERROR_INVALID_PARAMETER is the normal end of the process address space.
            let done = address != 0 && io::Error::last_os_error().raw_os_error() == Some(87);
            return (images, writable, errors || !done);
        }
        if region.State == MEM_COMMIT
            && region.Type == MEM_PRIVATE
            && region.Protect & PAGE_GUARD == 0
        {
            let protection = region.Protect & 0xff;
            if matches!(
                protection,
                PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY
            ) {
                if protection != PAGE_EXECUTE_READ {
                    writable += 1;
                }
                if sampled >= 96 {
                    errors = true;
                } else {
                    sampled += 1;
                    let mut bytes = [0u8; 4096];
                    let mut read = 0;
                    let ok = unsafe {
                        ReadProcessMemory(
                            handle.0,
                            region.BaseAddress,
                            bytes.as_mut_ptr().cast(),
                            region.RegionSize.min(bytes.len()),
                            &mut read,
                        )
                    };
                    if ok == 0 {
                        errors = true;
                    } else if pe_header(&bytes[..read]) {
                        images += 1;
                    }
                }
            }
        }
        let Some(next) = (region.BaseAddress as usize).checked_add(region.RegionSize) else {
            break;
        };
        if next <= address {
            break;
        }
        address = next;
    }
    (images, writable, true)
}

fn pe_header(bytes: &[u8]) -> bool {
    if !bytes.starts_with(b"MZ") {
        return false;
    }
    let Some(offset) = bytes
        .get(60..64)
        .and_then(|b| b.try_into().ok())
        .map(u32::from_le_bytes)
    else {
        return false;
    };
    offset >= 64
        && bytes
            .get(offset as usize..)
            .and_then(|b| b.get(..24))
            .is_some_and(|b| b.starts_with(b"PE\0\0") && b[6..8] != [0, 0])
}

fn driver_path(windows: &Path, raw: &str) -> Option<PathBuf> {
    let raw = raw.trim().trim_matches('"');
    let raw = raw.strip_prefix(r"\??\").unwrap_or(raw);
    let lower = raw.to_ascii_lowercase();
    let relative = [r"\systemroot\", r"%systemroot%\", r"%windir%\"]
        .iter()
        .find_map(|prefix| lower.starts_with(prefix).then(|| &raw[prefix.len()..]));
    let path = if let Some(relative) = relative {
        windows.join(relative)
    } else if lower.starts_with(r"system32\") {
        windows.join(raw)
    } else {
        PathBuf::from(raw)
    };
    (crate::quarantine::valid_local_path(&path)
        && path
            .extension()
            .is_some_and(|value| value.eq_ignore_ascii_case("sys")))
    .then_some(path)
}

fn loaded_drivers() -> Option<Vec<String>> {
    let mut bases = vec![std::ptr::null_mut(); 4096];
    let mut needed = 0u32;
    let capacity = (bases.len() * size_of::<usize>()) as u32;
    if unsafe { K32EnumDeviceDrivers(bases.as_mut_ptr(), capacity, &mut needed) } == 0
        || needed > capacity
    {
        return None;
    }
    bases.truncate(needed as usize / size_of::<usize>());
    if bases.iter().all(|base| base.is_null()) {
        return None;
    }
    let mut buffer = [0u16; 2048];
    let mut paths = Vec::new();
    for base in bases {
        if base.is_null() {
            continue;
        }
        let len =
            unsafe { K32GetDeviceDriverFileNameW(base, buffer.as_mut_ptr(), buffer.len() as u32) }
                as usize;
        if len > 0 && len < buffer.len() {
            paths.push(String::from_utf16_lossy(&buffer[..len]));
        }
    }
    (!paths.is_empty()).then_some(paths)
}

fn drivers() -> Source {
    let mut result = Source::new("Controladores y señales de rootkit");
    let windows = match native::windows_dir() {
        Ok(path) => path,
        Err(error) => return result.unavailable(error.to_string()),
    };
    let mut candidates = BTreeMap::new();
    let mut unresolved = 0usize;
    let loaded = loaded_drivers();
    for raw in loaded.iter().flatten() {
        if let Some(path) = driver_path(&windows, raw) {
            candidates.insert(path.to_string_lossy().to_ascii_lowercase(), path);
        } else {
            unresolved += 1;
        }
    }
    let services = match RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey(r"SYSTEM\CurrentControlSet\Services")
    {
        Ok(key) => key,
        Err(error) => return result.unavailable(error.to_string()),
    };
    for name in services.enum_keys() {
        let Ok(name) = name else {
            unresolved += 1;
            continue;
        };
        let Ok(key) = services.open_subkey(&name) else {
            unresolved += 1;
            continue;
        };
        let kind = key.get_value::<u32, _>("Type").unwrap_or(0);
        if kind & 3 == 0 {
            continue;
        }
        let raw: String = key
            .get_value("ImagePath")
            .unwrap_or_else(|_| format!(r"System32\drivers\{name}.sys"));
        if let Some(path) = driver_path(&windows, &raw) {
            candidates.insert(path.to_string_lossy().to_ascii_lowercase(), path);
        } else {
            unresolved += 1;
        }
    }
    let mut scanned = 0;
    for (name, path) in candidates {
        if [r"\appdata\", r"\downloads\", r"\users\public\", r"\temp\"]
            .iter()
            .any(|piece| name.contains(piece))
        {
            result.add(
                Level::Review,
                path.display().to_string(),
                vec![
                    "Controlador configurado en una ubicación habitual de archivos de usuario."
                        .into(),
                ],
            );
        }
        let hash = (|| -> io::Result<String> {
            if !native::on_local_drive(&path) {
                return Err(io::Error::other("Unidad no local"));
            }
            let file = scan::open_local_file(&path, false)?;
            if fs::File::metadata(&file)?.len() > scan::MAX_FILE {
                return Err(io::Error::other("Límite de tamaño"));
            }
            scan::hash_stream(file)
        })();
        match hash {
            Ok(hash) => {
                scanned += 1;
                if let Some(threat) = signatures::HASHES.get(hash.as_str()) {
                    result.add(Level::Detection, path.display().to_string(), vec![format!("SHA-256 conocido: {threat}. Requiere revisión fuera del sistema activo.")]);
                }
            }
            Err(_) => unresolved += 1,
        }
    }
    result.complete = loaded.is_some() && unresolved == 0;
    let loaded = loaded.map_or_else(
        || "lista de módulos cargados no disponible".into(),
        |paths| format!("{} módulos cargados visibles", paths.len()),
    );
    result.status =
        format!("{scanned} archivos verificados · {unresolved} rutas sin verificar · {loaded}");
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn checks_pe_headers_and_resolves_windows_driver_prefixes() {
        let mut bytes = [0; 96];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[60] = 64;
        assert!(!pe_header(&bytes));
        bytes[64..68].copy_from_slice(b"PE\0\0");
        bytes[70] = 1;
        assert!(pe_header(&bytes));
        let windows = Path::new(r"C:\Windows");
        assert_eq!(
            driver_path(windows, r"\SystemRoot\System32\drivers\sample.sys").unwrap(),
            windows.join(r"System32\drivers\sample.sys")
        );
        assert!(driver_path(windows, r"\Device\HarddiskVolume9\sample.sys").is_none());
    }
}
