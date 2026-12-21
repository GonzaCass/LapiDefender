use std::{
    collections::HashMap,
    io::{self, Cursor, Read, Write},
    path::{Path, PathBuf},
    sync::{Arc, Condvar, LazyLock, Mutex},
    time::{Duration, Instant, SystemTime},
};

use chrono::{DateTime, Utc};
use serde::Serialize;
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
use zip::ZipArchive;

use crate::{quarantine, scan, signatures};

const ESET_URL: &str = "https://codeload.github.com/eset/malware-ioc/zip/refs/heads/master";
const HASH_CACHE: &str = "eset-cache.tsv";
pub const HTTP_NOTICE: &str = include_str!("../assets/LICENSE-UREQ.txt");
const MAX_ARCHIVE: u64 = 12 * 1024 * 1024;
const MAX_CATALOG: u64 = 2 * 1024 * 1024;
const MAX_HASHES: usize = 20_000;
const MIN_HASHES: usize = 4_000;
const FRESH: Duration = Duration::from_secs(24 * 60 * 60);
const RETRY: Duration = Duration::from_secs(15 * 60);
type Hashes = HashMap<String, String>;

#[derive(Clone)]
struct Refresh {
    value: Arc<Hashes>,
    verified: SystemTime,
}

#[derive(Clone, Default)]
pub struct Snapshot {
    hashes: Option<Refresh>,
}

impl Snapshot {
    pub fn label(&self, hash: &str) -> Option<&str> {
        self.hashes.as_ref()?.value.get(hash).map(String::as_str)
    }

    pub fn additional_hashes(&self) -> usize {
        self.hashes.as_ref().map_or(0, |pack| {
            pack.value
                .keys()
                .filter(|hash| !signatures::HASHES.contains_key(hash.as_str()))
                .count()
        })
    }
}

#[derive(Serialize)]
pub struct Status {
    pub additional_hashes: usize,
    pub last_check: Option<DateTime<Utc>>,
    pub updating: bool,
}

struct State {
    snapshot: Snapshot,
    updating: bool,
    retry_at: Instant,
}

struct Service {
    folder: Option<PathBuf>,
    state: Mutex<State>,
    finished: Condvar,
}

static SERVICE: LazyLock<Service> = LazyLock::new(|| {
    let folder = signatures::import_folder().ok();
    let snapshot = folder.as_deref().map(load).unwrap_or_default();
    Service {
        folder,
        state: Mutex::new(State {
            snapshot,
            updating: false,
            retry_at: Instant::now(),
        }),
        finished: Condvar::new(),
    }
});

fn stale(pack: &Option<Refresh>) -> bool {
    pack.as_ref().is_none_or(|pack| {
        pack.verified.elapsed().is_ok_and(|age| age >= FRESH)
            || pack
                .verified
                .duration_since(SystemTime::now())
                .is_ok_and(|ahead| ahead > FRESH)
    })
}

pub fn start() {
    let Some(folder) = SERVICE.folder.clone() else {
        return;
    };
    let mut state = SERVICE.state.lock().unwrap();
    if state.updating || Instant::now() < state.retry_at || !stale(&state.snapshot.hashes) {
        return;
    }
    state.updating = true;
    state.retry_at = Instant::now() + RETRY;
    let spawned = std::thread::Builder::new()
        .name("definiciones".into())
        .spawn(move || {
            let updated = update_hash_catalog(&folder);
            let mut state = SERVICE.state.lock().unwrap();
            if let Ok(pack) = updated {
                state.snapshot.hashes = Some(pack);
            }
            state.updating = false;
            SERVICE.finished.notify_all();
        });
    if spawned.is_err() {
        state.updating = false;
    }
}

pub fn snapshot() -> Snapshot {
    start();
    let state = SERVICE.state.lock().unwrap();
    let (state, _) = SERVICE
        .finished
        .wait_timeout_while(state, Duration::from_secs(6), |state| {
            state.updating && state.snapshot.hashes.is_none()
        })
        .unwrap();
    state.snapshot.clone()
}

pub fn status() -> Status {
    start();
    let state = SERVICE.state.lock().unwrap();
    let saved = &state.snapshot;
    Status {
        additional_hashes: saved.additional_hashes(),
        last_check: saved
            .hashes
            .as_ref()
            .map(|pack| DateTime::from(pack.verified)),
        updating: state.updating,
    }
}

fn fetch_catalog() -> io::Result<Vec<u8>> {
    let config = ureq::Agent::config_builder()
        .https_only(true)
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(5)))
        .tls_config(
            TlsConfig::builder()
                .provider(TlsProvider::NativeTls)
                .root_certs(RootCerts::PlatformVerifier)
                .build(),
        )
        .build();
    let agent = ureq::Agent::new_with_config(config);
    let mut response = agent.get(ESET_URL).call().map_err(io::Error::other)?;
    if response.status() != 200 {
        return Err(io::Error::other(
            "La fuente de firmas no devolvió una descarga válida.",
        ));
    }
    response
        .body_mut()
        .with_config()
        .limit(MAX_ARCHIVE)
        .read_to_vec()
        .map_err(io::Error::other)
}

fn read_cache(path: &Path) -> io::Result<Refresh> {
    let file = scan::open_local_file(path, false)?;
    let verified = file.metadata()?.modified()?;
    let mut bytes = Vec::new();
    file.take(MAX_CATALOG + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_CATALOG {
        return Err(io::Error::other(
            "La copia local de definiciones supera el límite.",
        ));
    }
    let value = Arc::new(parse_catalog(&bytes)?);
    Ok(Refresh { value, verified })
}

fn load(folder: &Path) -> Snapshot {
    Snapshot {
        hashes: read_cache(&folder.join(HASH_CACHE)).ok(),
    }
}

fn save(folder: &Path, value: Hashes) -> io::Result<Refresh> {
    quarantine::initialize_root(folder)?;
    let mut staged = tempfile::NamedTempFile::new_in(folder)?;
    for (hash, group) in &value {
        writeln!(staged, "{hash}\t{group}")?;
    }
    staged.as_file().sync_all()?;
    let saved = staged
        .persist(folder.join(HASH_CACHE))
        .map_err(|error| error.error)?;
    Ok(Refresh {
        value: Arc::new(value),
        verified: saved.metadata()?.modified()?,
    })
}

fn update_hash_catalog(folder: &Path) -> io::Result<Refresh> {
    let data = fetch_catalog()?;
    let hashes = read_eset_archive(&data)?;
    save(folder, hashes)
}

fn hash_line(line: &str) -> bool {
    line.len() == 64 && line.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn campaign(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 96
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn utf8(bytes: &[u8]) -> io::Result<&str> {
    std::str::from_utf8(bytes).map_err(io::Error::other)
}

fn complete(hashes: Hashes) -> io::Result<Hashes> {
    if !(MIN_HASHES..=MAX_HASHES).contains(&hashes.len()) {
        return Err(io::Error::other(
            "El catálogo SHA-256 está incompleto o supera el límite.",
        ));
    }
    Ok(hashes)
}

fn parse_catalog(bytes: &[u8]) -> io::Result<Hashes> {
    let mut hashes = HashMap::new();
    for line in utf8(bytes)?.lines() {
        let (hash, group) = line
            .split_once('\t')
            .filter(|(hash, group)| hash_line(hash) && campaign(group))
            .ok_or_else(|| io::Error::other("Entrada inválida en el catálogo SHA-256."))?;
        hashes.insert(hash.to_ascii_lowercase(), group.to_owned());
    }
    complete(hashes)
}

fn read_eset_archive(bytes: &[u8]) -> io::Result<Hashes> {
    let mut archive = ZipArchive::new(Cursor::new(bytes)).map_err(io::Error::other)?;
    if archive.len() > 4096 {
        return Err(io::Error::other(
            "El catálogo de ESET supera el límite de archivos.",
        ));
    }
    let mut total = 0;
    let mut hashes = HashMap::new();
    for index in 0..archive.len() {
        let entry = archive.by_index(index).map_err(io::Error::other)?;
        let parts = entry.name().split('/').collect::<Vec<_>>();
        let [root, group, "samples.sha256"] = parts.as_slice() else {
            continue;
        };
        if !root.starts_with("malware-ioc-") || !campaign(group) {
            continue;
        }
        let group = (*group).to_owned();
        total += entry.size().min(MAX_CATALOG + 1);
        if total > MAX_CATALOG {
            return Err(io::Error::other(
                "El catálogo de ESET supera el límite de lectura.",
            ));
        }
        let mut text = String::new();
        entry.take(MAX_CATALOG + 1).read_to_string(&mut text)?;
        if text.len() as u64 > MAX_CATALOG {
            return Err(io::Error::other("La lista SHA-256 supera el límite."));
        }
        for line in text.lines().map(str::trim).filter(|line| hash_line(line)) {
            hashes.insert(line.to_ascii_lowercase(), group.clone());
        }
    }
    complete(hashes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use zip::{ZipWriter, write::SimpleFileOptions};

    #[test]
    fn reads_only_exact_digests_from_the_expected_eset_lists() {
        let mut archive = ZipWriter::new(Cursor::new(Vec::new()));
        let options = SimpleFileOptions::default();
        archive
            .start_file("malware-ioc-master/fixture/samples.sha256", options)
            .unwrap();
        for index in 0..MIN_HASHES {
            writeln!(archive, "{index:064x}").unwrap();
        }
        writeln!(archive, "# Not an indicator").unwrap();
        archive
            .start_file("malware-ioc-master/other/ignored.txt", options)
            .unwrap();
        writeln!(archive, "{:064x}", MIN_HASHES).unwrap();
        let buffer = archive.finish().unwrap().into_inner();
        let catalog = read_eset_archive(&buffer).unwrap();
        assert_eq!(catalog.len(), MIN_HASHES);
        assert_eq!(catalog.values().next().unwrap(), "fixture");
        assert!(!catalog.contains_key(&format!("{MIN_HASHES:064x}")));
        assert!(read_eset_archive(b"incomplete download").is_err());
    }

    #[test]
    fn previously_valid_definitions_can_be_loaded_without_a_download() {
        let dir = tempfile::tempdir().unwrap();
        let mut text = Vec::new();
        for index in 0..MIN_HASHES {
            writeln!(text, "{index:064x}\tfixture").unwrap();
        }
        let catalog = parse_catalog(&text).unwrap();
        let saved = save(dir.path(), catalog).unwrap();
        assert!(parse_catalog(b"invalid or truncated data").is_err());
        let snapshot = load(dir.path());
        assert_eq!(snapshot.hashes.as_ref().unwrap().verified, saved.verified);
        assert_eq!(snapshot.label(&format!("{:064x}", 1)), Some("fixture"));
        assert!(!stale(&snapshot.hashes));
    }
}
