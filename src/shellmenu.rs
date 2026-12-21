//! Entrada «Analizar con LapiDefender» en el clic derecho del Explorador, solo para el usuario actual.

use windows_sys::Win32::System::Registry::{
    RegDeleteTreeW, RegGetValueW, RegSetKeyValueW, HKEY_CURRENT_USER, REG_SZ, RRF_RT_REG_SZ,
};

use crate::native;

const KEYS: [&str; 2] = [
    r"Software\Classes\*\shell\LapiDefender",
    r"Software\Classes\Directory\shell\LapiDefender",
];
pub const SCAN_FLAG: &str = "--escanear";

fn set(key: &str, name: Option<&str>, value: &str) -> Result<(), String> {
    let key = native::wide(key);
    let name = name.map(native::wide);
    let data = native::wide(value);
    let status = unsafe {
        RegSetKeyValueW(
            HKEY_CURRENT_USER,
            key.as_ptr(),
            name.as_ref().map_or(std::ptr::null(), |n| n.as_ptr()),
            REG_SZ,
            data.as_ptr().cast(),
            (data.len() * 2) as u32,
        )
    };
    if status == 0 { Ok(()) } else { Err(format!("No se pudo escribir el menú contextual (código {status}).")) }
}

fn command_for(exe: &str) -> String {
    format!("\"{exe}\" {SCAN_FLAG} \"%1\"")
}

pub fn enabled() -> bool {
    let key = native::wide(format!(r"{}\command", KEYS[0]));
    let mut buffer = [0u16; 1024];
    let mut size = (buffer.len() * 2) as u32;
    let status = unsafe {
        RegGetValueW(HKEY_CURRENT_USER, key.as_ptr(), std::ptr::null(), RRF_RT_REG_SZ, std::ptr::null_mut(), buffer.as_mut_ptr().cast(), &mut size)
    };
    status == 0 && String::from_utf16_lossy(&buffer[..(size as usize / 2).saturating_sub(1)]).contains(SCAN_FLAG)
}

pub fn install() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let exe = exe.to_string_lossy();
    for key in KEYS {
        set(key, None, "Analizar con LapiDefender")?;
        set(key, Some("Icon"), &format!("\"{exe}\",0"))?;
        set(&format!(r"{key}\command"), None, &command_for(&exe))?;
    }
    Ok(())
}

pub fn remove() -> Result<(), String> {
    for key in KEYS {
        let wide = native::wide(key);
        let status = unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, wide.as_ptr()) };
        // 2 = ERROR_FILE_NOT_FOUND: ya no estaba.
        if status != 0 && status != 2 {
            return Err(format!("No se pudo quitar el menú contextual (código {status})."));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn command_quotes_exe_and_target() {
        assert_eq!(super::command_for(r"C:\A B\LapiDefender.exe"), r#""C:\A B\LapiDefender.exe" --escanear "%1""#);
    }
}
