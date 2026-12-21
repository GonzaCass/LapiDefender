//! Consulta de VirusTotal por huella SHA-256. Nunca se sube el archivo: solo se manda la huella,
//! y solo cuando el usuario lo pide. La clave de API es del usuario y se guarda cifrada con DPAPI.

use std::{path::PathBuf, time::Duration};

use serde::Serialize;
use serde_json::Value;
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};

use crate::native;

const API: &str = "https://www.virustotal.com/api/v3/files/";
const MAX_BODY: u64 = 4 * 1024 * 1024;

#[derive(Serialize)]
pub struct Report {
    pub found: bool,
    pub malicious: u64,
    pub suspicious: u64,
    pub harmless: u64,
    pub undetected: u64,
    pub engines: u64,
    pub label: Option<String>,
    pub name: Option<String>,
    pub last_analysis: Option<i64>,
}

pub fn is_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn web_url(sha256: &str) -> Option<String> {
    is_sha256(sha256).then(|| format!("https://www.virustotal.com/gui/file/{}", sha256.to_ascii_lowercase()))
}

fn key_path() -> PathBuf {
    native::known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_LocalAppData)
        .unwrap_or_else(|_| std::env::temp_dir())
        .join(r"LapiDefender\virustotal.key")
}

pub fn has_key() -> bool {
    key_path().is_file()
}

pub fn save_key(key: &str) -> Result<(), String> {
    let key = key.trim();
    if !is_sha256(key) {
        return Err("La clave de VirusTotal tiene 64 letras y números. Copiala completa desde tu perfil.".into());
    }
    let sealed = dpapi(key.as_bytes(), true)?;
    let path = key_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    std::fs::write(&path, sealed).map_err(|e| e.to_string())
}

pub fn clear_key() -> Result<(), String> {
    match std::fs::remove_file(key_path()) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error.to_string()),
        _ => Ok(()),
    }
}

fn load_key() -> Result<String, String> {
    let sealed = std::fs::read(key_path())
        .map_err(|_| "Cargá tu clave de VirusTotal en Ajustes para ver el resultado acá.".to_string())?;
    let plain = dpapi(&sealed, false)?;
    String::from_utf8(plain).map_err(|_| "La clave guardada no es válida. Volvé a cargarla en Ajustes.".into())
}

/// Cifra o descifra con la cuenta de Windows actual (DPAPI).
fn dpapi(input: &[u8], protect: bool) -> Result<Vec<u8>, String> {
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::Cryptography::{CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB},
    };
    let source = CRYPT_INTEGER_BLOB { cbData: input.len() as u32, pbData: input.as_ptr() as *mut u8 };
    let mut output = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
    let ok = unsafe {
        if protect {
            CryptProtectData(&source, std::ptr::null(), std::ptr::null(), std::ptr::null(), std::ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut output)
        } else {
            CryptUnprotectData(&source, std::ptr::null_mut(), std::ptr::null(), std::ptr::null(), std::ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut output)
        }
    };
    if ok == 0 || output.pbData.is_null() {
        return Err("Windows no pudo proteger la clave de VirusTotal.".into());
    }
    let bytes = unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec() };
    unsafe { LocalFree(output.pbData.cast()) };
    Ok(bytes)
}

pub fn lookup(sha256: &str) -> Result<Report, String> {
    if !is_sha256(sha256) {
        return Err("Huella SHA-256 inválida.".into());
    }
    let key = load_key()?;
    let config = ureq::Agent::config_builder()
        .https_only(true)
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(15)))
        .tls_config(TlsConfig::builder().provider(TlsProvider::NativeTls).root_certs(RootCerts::PlatformVerifier).build())
        .build();
    let agent = ureq::Agent::new_with_config(config);
    let mut response = match agent.get(format!("{API}{}", sha256.to_ascii_lowercase())).header("x-apikey", &key).call() {
        Ok(response) => response,
        Err(ureq::Error::StatusCode(404)) => return Ok(Report::not_found()),
        Err(ureq::Error::StatusCode(401 | 403)) => {
            return Err("VirusTotal rechazó la clave. Revisala en Ajustes.".into())
        }
        Err(ureq::Error::StatusCode(429)) => {
            return Err("Se alcanzó el límite de consultas gratuitas de VirusTotal (4 por minuto). Probá en un rato.".into())
        }
        Err(error) => return Err(format!("No se pudo consultar VirusTotal. {error}")),
    };
    let body = response.body_mut().with_config().limit(MAX_BODY).read_to_string().map_err(|e| e.to_string())?;
    let value: Value = serde_json::from_str(&body).map_err(|_| "VirusTotal devolvió una respuesta inválida.".to_string())?;
    Ok(Report::from_json(&value))
}

impl Report {
    fn not_found() -> Self {
        Self { found: false, malicious: 0, suspicious: 0, harmless: 0, undetected: 0, engines: 0, label: None, name: None, last_analysis: None }
    }

    fn from_json(value: &Value) -> Self {
        let attributes = &value["data"]["attributes"];
        let stats = &attributes["last_analysis_stats"];
        let count = |field: &str| stats[field].as_u64().unwrap_or(0);
        let engines = stats.as_object().map_or(0, |map| map.values().filter_map(Value::as_u64).sum());
        Self {
            found: true,
            malicious: count("malicious"),
            suspicious: count("suspicious"),
            harmless: count("harmless"),
            undetected: count("undetected"),
            engines,
            label: attributes["popular_threat_classification"]["suggested_threat_label"].as_str().map(str::to_owned),
            name: attributes["meaningful_name"].as_str().map(str::to_owned),
            last_analysis: attributes["last_analysis_date"].as_i64(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_hashes_and_builds_web_link() {
        let hash = "A".repeat(64);
        assert!(is_sha256(&hash));
        assert!(!is_sha256("abc"));
        assert!(!is_sha256(&"g".repeat(64)));
        assert_eq!(web_url(&hash).unwrap(), format!("https://www.virustotal.com/gui/file/{}", "a".repeat(64)));
        assert!(web_url("../x").is_none());
    }

    #[test]
    fn dpapi_round_trip() {
        let sealed = dpapi(b"clave de prueba", true).unwrap();
        assert_ne!(sealed, b"clave de prueba");
        assert_eq!(dpapi(&sealed, false).unwrap(), b"clave de prueba");
    }

    #[test]
    fn reads_analysis_stats() {
        let value = serde_json::json!({ "data": { "attributes": {
            "last_analysis_stats": { "malicious": 40, "suspicious": 2, "harmless": 0, "undetected": 20, "timeout": 1 },
            "popular_threat_classification": { "suggested_threat_label": "trojan.lumma" },
            "meaningful_name": "setup.exe", "last_analysis_date": 1_700_000_000
        }}});
        let report = Report::from_json(&value);
        assert!(report.found);
        assert_eq!((report.malicious, report.suspicious, report.engines), (40, 2, 63));
        assert_eq!(report.label.as_deref(), Some("trojan.lumma"));
    }
}
