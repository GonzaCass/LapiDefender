//! Actualizaciones desde GitHub Releases: baja el instalador y lo corre en modo silencioso.
use std::{fs, io::Read, os::windows::process::CommandExt, path::Path, process::Command};

use serde::Serialize;
use serde_json::Value;

pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
const REPO: &str = "GonzaCass/LapiDefender";
const ALLOWED: &str = "https://github.com/GonzaCass/LapiDefender/releases/download/";
const NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Serialize)]
pub struct UpdateInfo {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub download_url: Option<String>,
    pub release_url: String,
    pub notes: String,
}

fn semver(raw: &str) -> (u32, u32, u32) {
    let mut parts = raw
        .trim()
        .trim_start_matches(['v', 'V'])
        .split(['.', '-'])
        .map(|part| part.parse().unwrap_or(0));
    (
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
    )
}

fn curl(args: &[&str]) -> Result<String, String> {
    let output = Command::new("curl.exe")
        .args(args)
        .creation_flags(NO_WINDOW)
        .output()
        .map_err(|error| format!("No se pudo usar curl: {error}"))?;
    if !output.status.success() {
        return Err("No hay conexión con GitHub en este momento.".into());
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn parse(raw: &str, current: &str) -> Result<UpdateInfo, String> {
    let value: Value = serde_json::from_str(raw).map_err(|error| format!("Respuesta inválida: {error}"))?;
    let tag = value["tag_name"].as_str().unwrap_or(current).to_string();
    let assets: Vec<&Value> = match &value["assets"] {
        Value::Array(items) => items.iter().collect(),
        Value::Object(object) => object
            .get("value")
            .and_then(Value::as_array)
            .map(|items| items.iter().collect())
            .unwrap_or_default(),
        _ => Vec::new(),
    };
    let download_url = assets
        .iter()
        .filter_map(|asset| asset["browser_download_url"].as_str())
        .find(|url| {
            let lower = url.to_lowercase();
            url.starts_with(ALLOWED) && lower.contains("setup") && lower.ends_with(".exe")
        })
        .map(str::to_string);
    Ok(UpdateInfo {
        current_version: format!("v{}", current.trim_start_matches('v')),
        update_available: semver(&tag) > semver(current),
        latest_version: tag,
        download_url,
        release_url: value["html_url"]
            .as_str()
            .unwrap_or("https://github.com/GonzaCass/LapiDefender/releases/latest")
            .to_string(),
        notes: value["body"].as_str().unwrap_or("").to_string(),
    })
}

pub fn check() -> Result<UpdateInfo, String> {
    let url = format!("https://api.github.com/repos/{REPO}/releases/latest");
    let agent = format!("User-Agent: LapiDefender/{CURRENT_VERSION}");
    let raw = curl(&["-fsSL", "--max-time", "12", "-H", "Accept: application/vnd.github+json", "-H", &agent, &url])?;
    parse(&raw, CURRENT_VERSION)
}

fn looks_like_exe(path: &Path) -> Result<(), String> {
    let mut file = fs::File::open(path).map_err(|error| error.to_string())?;
    let mut magic = [0u8; 2];
    file.read_exact(&mut magic).map_err(|error| error.to_string())?;
    if &magic != b"MZ" || file.metadata().map(|meta| meta.len()).unwrap_or(0) < 512 * 1024 {
        return Err("La descarga no es un instalador válido.".into());
    }
    Ok(())
}

pub fn install(url: &str) -> Result<String, String> {
    if !url.starts_with(ALLOWED) || !url.to_lowercase().ends_with(".exe") {
        return Err("Dirección de actualización no autorizada.".into());
    }
    let name = url.rsplit('/').next().unwrap_or("LapiDefender-Setup.exe");
    let dir = std::env::temp_dir().join("LapiDefender-update");
    fs::create_dir_all(&dir).map_err(|error| error.to_string())?;
    let target = dir.join(name);
    let target_text = target.to_string_lossy().to_string();
    curl(&["-fL", "--max-time", "300", "-o", &target_text, url])?;
    looks_like_exe(&target)?;
    Command::new(&target)
        .args(["/SILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/CLOSEAPPLICATIONS"])
        .spawn()
        .map_err(|error| format!("No se pudo abrir el instalador: {error}"))?;
    Ok("Instalando la actualización. LapiDefender se vuelve a abrir solo.".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_setup_and_compares_versions() {
        let raw = r#"{"tag_name":"v1.2.0","html_url":"x","body":"n","assets":[
            {"browser_download_url":"https://github.com/GonzaCass/LapiDefender/releases/download/v1.2.0/LapiDefender-1.2.0-portable.exe"},
            {"browser_download_url":"https://github.com/GonzaCass/LapiDefender/releases/download/v1.2.0/LapiDefender-Setup-1.2.0.exe"}]}"#;
        let info = parse(raw, "1.0.0").unwrap();
        assert!(info.update_available);
        assert!(info.download_url.unwrap().contains("Setup"));
        assert!(!parse(raw, "1.2.0").unwrap().update_available);
    }
}
