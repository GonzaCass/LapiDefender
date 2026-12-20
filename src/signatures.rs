use std::{collections::HashMap, sync::LazyLock};

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};

const SHA256: &str = include_str!("../assets/signatures/known-sha256.tsv");
pub const ESET_NOTICE: &str = include_str!("../assets/signatures/LICENSE-ESET.txt");
pub const HEURISTIC_COUNT: usize = 3;

pub static HASHES: LazyLock<HashMap<&'static str, &'static str>> = LazyLock::new(|| {
    SHA256
        .lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| {
            let (hash, info) = line.split_once('\t')?;
            let (family, _) = info.split_once('\t')?;
            Some((hash, family))
        })
        .collect()
});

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
    fn bundled_hashes_cover_multiple_families() {
        assert_eq!(HASHES.len(), 1351);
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
