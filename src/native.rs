use std::{
    ffi::{OsStr, OsString},
    io,
    mem::{size_of, zeroed},
    os::windows::ffi::{OsStrExt, OsStringExt},
    path::PathBuf,
    ptr::null_mut,
};

use windows::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS, GetLastError, HANDLE,
        INVALID_HANDLE_VALUE,
    },
    System::{
        Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
            TH32CS_SNAPPROCESS,
        },
        EventLog::*,
        SystemInformation::GetWindowsDirectoryW,
        Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW},
    },
    UI::Shell::SHGetKnownFolderPath,
};

pub fn wide(value: impl AsRef<OsStr>) -> Vec<u16> {
    value
        .as_ref()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

pub fn command_arguments(arguments: &str) -> Option<Vec<String>> {
    use windows_sys::Win32::{Foundation::LocalFree, UI::Shell::CommandLineToArgvW};
    if arguments.len() > 32_768 || arguments.contains('\0') {
        return None;
    }
    // Windows treats the first argument as an executable, so provide a dummy one.
    let input = wide(format!("fixture.exe {arguments}"));
    let mut count = 0;
    let raw = unsafe { CommandLineToArgvW(input.as_ptr(), &mut count) };
    if raw.is_null() {
        return None;
    }
    let result = unsafe {
        std::slice::from_raw_parts(raw, count as usize).iter().skip(1).map(|&value| {
            let length = (0..).find(|&index| *value.add(index) == 0).unwrap();
            String::from_utf16(std::slice::from_raw_parts(value, length)).ok()
        }).collect()
    };
    unsafe { LocalFree(raw.cast()) };
    result
}

pub fn on_local_drive(path: &std::path::Path) -> bool {
    use std::path::{Component, Prefix};
    use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;
    let Some(Component::Prefix(prefix)) = path.components().next() else { return false; };
    let drive = match prefix.kind() {
        Prefix::Disk(drive) | Prefix::VerbatimDisk(drive) => drive,
        _ => return false,
    };
    let root = [drive as u16, b':' as u16, b'\\' as u16, 0];
    path.is_absolute() && matches!(unsafe { GetDriveTypeW(root.as_ptr()) }, 2 | 3)
}

pub fn volume_id(path: &std::path::Path) -> io::Result<String> {
    use windows_sys::Win32::Storage::FileSystem::{GetVolumeNameForVolumeMountPointW, GetVolumePathNameW};
    let input = wide(path);
    let mut mount = vec![0u16; 32_768];
    if unsafe { GetVolumePathNameW(input.as_ptr(), mount.as_mut_ptr(), mount.len() as u32) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut volume = [0u16; 96];
    if unsafe { GetVolumeNameForVolumeMountPointW(mount.as_ptr(), volume.as_mut_ptr(), volume.len() as u32) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let end = volume.iter().position(|&character| character == 0).unwrap_or(volume.len());
    Ok(String::from_utf16_lossy(&volume[..end]).to_ascii_lowercase())
}

pub fn file_volume_id(file: &std::fs::File) -> io::Result<String> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_NAME_OPENED, GetFinalPathNameByHandleW, VOLUME_NAME_GUID,
    };
    let mut path = vec![0u16; 32_768];
    let len = unsafe {
        GetFinalPathNameByHandleW(
            file.as_raw_handle(), path.as_mut_ptr(), path.len() as u32,
            FILE_NAME_OPENED | VOLUME_NAME_GUID,
        )
    } as usize;
    if len == 0 || len >= path.len() {
        return Err(io::Error::last_os_error());
    }
    let path = String::from_utf16_lossy(&path[..len]).to_ascii_lowercase();
    let end = path.find("}\\").ok_or_else(|| io::Error::other("Volumen sin identificador."))? + 2;
    Ok(path[..end].to_owned())
}

struct EventHandle(EVT_HANDLE);

impl Drop for EventHandle {
    fn drop(&mut self) {
        unsafe { EvtClose(self.0) };
    }
}

pub fn visit_events(
    channel: &str,
    query: &str,
    limit: usize,
    mut visit: impl FnMut(&str),
) -> io::Result<(usize, usize)> {
    let channel = wide(channel);
    let query = wide(query);
    let handle = unsafe {
        EvtQuery(
            0,
            channel.as_ptr(),
            query.as_ptr(),
            EvtQueryChannelPath | EvtQueryReverseDirection,
        )
    };
    if handle == 0 {
        return Err(io::Error::last_os_error());
    }
    let query = EventHandle(handle);
    let (mut count, mut failures) = (0, 0);
    let mut xml_buffer: Vec<u16> = Vec::new();
    let mut handles = [0; 24];
    while count < limit {
        let batch = (limit - count).min(handles.len()) as u32;
        let mut fetched = 0;
        if unsafe { EvtNext(query.0, batch, handles.as_mut_ptr(), 2_000, 0, &mut fetched) } == 0 {
            let code = unsafe { GetLastError() };
            if code == ERROR_NO_MORE_ITEMS {
                break;
            }
            if count == 0 {
                return Err(io::Error::from_raw_os_error(code as i32));
            }
            failures += 1;
            break;
        }
        for raw in handles.iter().take(fetched as usize) {
            let event = EventHandle(*raw);
            count += 1;
            match render_event(&event, &mut xml_buffer) {
                Some(xml) => visit(&xml),
                None => failures += 1,
            }
        }
        if fetched == 0 {
            break;
        }
    }
    Ok((count, failures))
}

fn render_event(event: &EventHandle, buffer: &mut Vec<u16>) -> Option<String> {
    let (mut bytes, mut properties) = (0, 0);
    let mut render = |buffer: &mut Vec<u16>| unsafe {
        EvtRender(
            0,
            event.0,
            EvtRenderEventXml,
            (buffer.len() * 2) as u32,
            buffer.as_mut_ptr().cast(),
            &mut bytes,
            &mut properties,
        )
    };
    if render(buffer) == 0 {
        if unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER
            || bytes == 0
            || bytes > 4 * 1024 * 1024
        {
            return None;
        }
        buffer.resize((bytes as usize).div_ceil(2), 0);
        if unsafe {
            EvtRender(
                0,
                event.0,
                EvtRenderEventXml,
                (buffer.len() * 2) as u32,
                buffer.as_mut_ptr().cast(),
                &mut bytes,
                &mut properties,
            )
        } == 0
        {
            return None;
        }
    }
    let used = (bytes as usize / 2).checked_sub(1)?;
    String::from_utf16(buffer.get(..used)?).ok()
}

pub fn known_folder(id: &windows_sys::core::GUID) -> io::Result<PathBuf> {
    let mut ptr = null_mut();
    let status = unsafe { SHGetKnownFolderPath(id, 0, null_mut(), &mut ptr) };
    if status < 0 || ptr.is_null() {
        return Err(io::Error::other(
            "Windows no devolvió la carpeta del sistema",
        ));
    }
    let mut units = 0;
    let result = unsafe {
        while *ptr.add(units) != 0 {
            units += 1;
        }
        let value = OsString::from_wide(std::slice::from_raw_parts(ptr, units));
        CoTaskMemFree(Some(ptr.cast()));
        PathBuf::from(value)
    };
    Ok(result)
}

pub fn windows_dir() -> io::Result<PathBuf> {
    let mut buffer = vec![0; 32_768];
    let length = unsafe { GetWindowsDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    if length == 0 || length >= buffer.len() {
        return Err(io::Error::last_os_error());
    }
    Ok(PathBuf::from(OsString::from_wide(&buffer[..length])))
}

pub fn process_images() -> Vec<PathBuf> {
    let mut buffer = vec![0; 32_768];
    process_entries().unwrap_or_default().into_iter().filter_map(|(pid, _)| {
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() { return None; }
        let handle = ProcessHandle(handle);
        let mut length = buffer.len() as u32;
        let read = unsafe { QueryFullProcessImageNameW(handle.0, 0, buffer.as_mut_ptr(), &mut length) };
        (read != 0).then(|| PathBuf::from(OsString::from_wide(&buffer[..length as usize])))
    }).collect()
}

pub fn process_entries() -> io::Result<Vec<(u32, String)>> {
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let snapshot = ProcessHandle(snapshot);
    let mut entry: PROCESSENTRY32W = unsafe { zeroed() };
    entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
    if unsafe { Process32FirstW(snapshot.0, &mut entry) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut processes = Vec::new();
    loop {
        let end = entry.szExeFile.iter().position(|&ch| ch == 0).unwrap_or(entry.szExeFile.len());
        processes.push((entry.th32ProcessID, String::from_utf16_lossy(&entry.szExeFile[..end])));
        if unsafe { Process32NextW(snapshot.0, &mut entry) } == 0 { break; }
    }
    Ok(processes)
}

pub(crate) struct ProcessHandle(pub(crate) HANDLE);
impl Drop for ProcessHandle {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

/// Firma Authenticode válida según Windows (sin consultar la red). Se usa para no marcar como
/// sospechosos, solo por heurística, a programas firmados por su fabricante.
pub fn has_valid_signature(path: &std::path::Path) -> bool {
    use windows_sys::Win32::Security::WinTrust::{
        WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL,
        WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
        WinVerifyTrust,
    };
    let wide_path = wide(path.as_os_str());
    let mut file = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: wide_path.as_ptr(),
        hFile: std::ptr::null_mut(),
        pgKnownSubject: std::ptr::null_mut(),
    };
    unsafe {
        let mut data: WINTRUST_DATA = std::mem::zeroed();
        data.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
        data.dwUIChoice = WTD_UI_NONE;
        data.fdwRevocationChecks = WTD_REVOKE_NONE;
        data.dwUnionChoice = WTD_CHOICE_FILE;
        data.Anonymous.pFile = &mut file;
        data.dwStateAction = WTD_STATEACTION_VERIFY;
        data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let status = WinVerifyTrust(
            std::ptr::null_mut(),
            &mut action,
            &mut data as *mut WINTRUST_DATA as *mut _,
        );
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(std::ptr::null_mut(), &mut action, &mut data as *mut WINTRUST_DATA as *mut _);
        status == 0
    }
}

/// Carpeta de apps de la Microsoft Store: solo se escribe con paquetes firmados instalados por Windows.
pub fn is_store_app(path: &std::path::Path) -> bool {
    path.to_string_lossy().to_ascii_lowercase().contains(r"\program files\windowsapps\")
}
