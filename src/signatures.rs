use std::{
    collections::HashMap,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::LazyLock,
};

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};

const SHA256: &str = include_str!("../assets/signatures/known-sha256.tsv");
const ESET_CATALOG: &str = include_str!("../assets/signatures/eset-sha256.tsv");
const BLACKLOTUS: &str = include_str!("../assets/signatures/blacklotus-sha256.txt");
const CLICKFIX: &str = include_str!("../assets/signatures/clickfix-sha256.tsv");
pub const ESET_NOTICE: &str = include_str!("../assets/signatures/LICENSE-ESET.txt");
pub const NOTATIN_NOTICE: &str = include_str!("../assets/LICENSE-NOTATIN.txt");
pub const HEURISTIC_COUNT: usize = 3;

pub static HASHES: LazyLock<HashMap<&'static str, &'static str>> = LazyLock::new(|| {
    SHA256
        .lines()
        .chain(ESET_CATALOG.lines())
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| {
            let (hash, info) = line.split_once('\t')?;
            let (family, _) = info.split_once('\t')?;
            Some((hash, family))
        })
        .chain(BLACKLOTUS.lines().filter_map(|line| {
            let hash = line.trim();
            (hash.len() == 64 && hash.bytes().all(|byte| byte.is_ascii_hexdigit()))
                .then_some((hash, "Indicador de BlackLotus"))
        }))
        .chain([(EICAR, "EICAR (archivo de prueba, no es un virus)")])
        .chain(CLICKFIX.lines().filter(|line| !line.starts_with('#')).filter_map(|line| line.split_once('\t')))
        .collect()
});

pub fn source(family: &str) -> &'static str {
    if family.starts_with("EICAR") { "prueba estándar de antivirus" } else if family.starts_with("ClickFix (PDF Viewer)") { "Microsoft Threat Intelligence" } else { "ESET Research" }
}

/// SHA-256 de los 68 bytes de EICAR, que todos los antivirus detectan para poder probarlos.
const EICAR: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
const HSB_LIMIT: u64 = 24 * 1024 * 1024;

#[derive(Default)]
pub struct Imported(HashMap<String, (u64, String)>);

impl Imported {
    pub fn count(&self) -> usize {
        self.0.len()
    }

    pub fn label(&self, hash: &str, size: u64) -> Option<&str> {
        self.0
            .get(hash)
            .and_then(|(expected, label)| (*expected == size).then_some(label.as_str()))
    }
}

pub(crate) fn import_folder() -> io::Result<PathBuf> {
    use windows_sys::Win32::UI::Shell::FOLDERID_LocalAppData;
    Ok(crate::native::known_folder(&FOLDERID_LocalAppData)?.join(r"LapiDefender\Signatures"))
}

fn read_hsb(path: &Path) -> io::Result<Imported> {
    let file = crate::scan::open_local_file(path, false)?;
    if file.metadata()?.len() > HSB_LIMIT {
        return Err(io::Error::other("La base supera 24 MiB."));
    }
    let mut text = String::new();
    file.take(HSB_LIMIT + 1).read_to_string(&mut text)?;
    if text.len() as u64 > HSB_LIMIT {
        return Err(io::Error::other("La base supera 24 MiB."));
    }
    parse_hsb(&text)
}

fn parse_hsb(text: &str) -> io::Result<Imported> {
    let mut signatures = HashMap::new();
    for (index, line) in text.trim_start_matches('\u{feff}').lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split(':');
        let hash = fields.next().unwrap_or_default();
        let size = fields.next().and_then(|value| value.parse::<u64>().ok());
        let name = fields.next().unwrap_or_default();
        if hash.len() != 64
            || !hash.bytes().all(|byte| byte.is_ascii_hexdigit())
            || !size.is_some_and(|value| value > 0 && value <= crate::scan::MAX_FILE)
            || name.is_empty()
            || name.len() > 160
            || name.chars().any(char::is_control)
            || fields.next().is_some()
        {
            return Err(io::Error::other(format!(
                "Firma inválida en la línea {}. Se espera SHA-256:tamaño:nombre.",
                index + 1
            )));
        }
        signatures.insert(
            hash.to_ascii_lowercase(),
            (size.unwrap_or_default(), name.into()),
        );
    }
    Ok(Imported(signatures))
}

pub fn local() -> io::Result<Imported> {
    match read_hsb(&import_folder()?.join("local.hsb")) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Imported::default()),
        result => result,
    }
}

pub fn import_hsb(path: &Path) -> io::Result<usize> {
    if !crate::native::on_local_drive(path) {
        return Err(io::Error::other("Elegí un archivo en una unidad local."));
    }
    let parsed = read_hsb(path)?;
    if parsed.count() == 0 {
        return Err(io::Error::other("La base no contiene firmas."));
    }
    let folder = import_folder()?;
    crate::quarantine::initialize_root(&folder)?;
    let mut staging = tempfile::NamedTempFile::new_in(&folder)?;
    for (hash, (size, name)) in &parsed.0 {
        writeln!(staging, "{hash}:{size}:{name}")?;
    }
    staging.as_file().sync_all()?;
    staging
        .persist(folder.join("local.hsb"))
        .map_err(|error| error.error)?;
    Ok(parsed.count())
}

const INDICATORS: &[&str] = &[
    "Login Data",
    "Local State",
    "logins.json",
    "key4.db",
    "CryptUnprotectData",
    "api/webhooks",
    "api.telegram.org",
    "CreateRemoteThread",
    "WriteProcessMemory",
    "VirtualAllocEx",
    "InternetOpenUrl",
    "WinHttpOpenRequest",
    "vssadmin",
    "ShadowCopy",
    "decryptor",
    "ransom",
];

static MATCHER: LazyLock<AhoCorasick> = LazyLock::new(|| {
    let ascii = INDICATORS.iter().map(|value| value.as_bytes().to_vec());
    let wide = INDICATORS
        .iter()
        .map(|value| value.encode_utf16().flat_map(u16::to_le_bytes).collect());
    AhoCorasickBuilder::new()
        .ascii_case_insensitive(true)
        .build(ascii.chain(wide))
        .expect("patrones de diagnóstico constantes")
});

pub fn pe_signals(data: &[u8]) -> Vec<String> {
    if !is_pe(data) {
        return Vec::new();
    }
    let mut found = [false; INDICATORS.len()];
    for hit in MATCHER.find_overlapping_iter(data) {
        found[hit.pattern().as_usize() % INDICATORS.len()] = true;
    }
    [
        (
            ((found[0] && found[1]) || (found[2] && found[3]))
                && found[4]
                && (found[5] || found[6]),
            "Acceso potencial a credenciales del navegador combinado con un canal externo",
        ),
        (
            found[7] && found[8] && found[9] && (found[10] || found[11]),
            "Indicadores simultáneos de modificación de procesos y acceso a red",
        ),
        (
            found[12] && found[13] && found[14] && found[15],
            "Indicadores de acceso a copias de sombra y textos asociados a rescate",
        ),
    ]
    .into_iter()
    .filter(|(matched, _)| *matched)
    .map(|(_, label)| label.into())
    .collect()
}

fn is_pe(data: &[u8]) -> bool {
    if !data.starts_with(b"MZ") {
        return false;
    }
    let Some(offset) = data
        .get(60..64)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u32::from_le_bytes)
    else {
        return false;
    };
    let offset = offset as usize;
    offset >= 64
        && data
            .get(offset..)
            .is_some_and(|tail| tail.starts_with(b"PE\0\0"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_sized_sha256_only() {
        let hash = "a".repeat(64);
        let parsed = parse_hsb(&format!("# fixture\n{hash}:3:Fixture")).unwrap();
        assert_eq!(parsed.label(&hash, 3), Some("Fixture"));
        assert_eq!(parsed.label(&hash, 4), None);
        assert!(parse_hsb(&format!("{hash}:*:Fixture")).is_err());
        assert!(parse_hsb("abcd:3:Fixture").is_err());
    }

    #[test]
    fn bundled_hashes_cover_multiple_families() {
        assert_eq!(HASHES.len(), 5026);
        assert!(HASHES.values().any(|value| *value == "Lumma Stealer"));
        assert!(HASHES.values().any(|value| *value == "HotPage (adware)"));
        assert!(
            HASHES
                .keys()
                .all(|hash| hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()))
        );
    }

    #[test]
    fn executable_heuristics_require_a_combination() {
        let mut bytes = vec![0; 90];
        bytes[0..2].copy_from_slice(b"MZ");
        bytes[60] = 64;
        bytes[64..68].copy_from_slice(b"PE\0\0");
        bytes.extend_from_slice(b"Login Data\0CryptUnprotectData\0");
        assert!(pe_signals(&bytes).is_empty());
        bytes.extend("Local State".encode_utf16().flat_map(u16::to_le_bytes));
        bytes.extend_from_slice(b"\0api/webhooks");
        assert_eq!(pe_signals(&bytes).len(), 1);
        bytes[0] = 0;
        assert!(pe_signals(&bytes).is_empty());
    }
}
