use std::{
    collections::{HashMap, HashSet},
    fmt,
    fs::{self, File, OpenOptions},
    io::{self, Cursor, Read, Seek, SeekFrom},
    os::windows::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
};

use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use walkdir::{DirEntry, WalkDir};
use windows_sys::Win32::{
    Foundation::GENERIC_READ,
    Storage::FileSystem::{
        DELETE, FILE_ATTRIBUTE_OFFLINE, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_FLAG_SEQUENTIAL_SCAN, FILE_SHARE_READ, GetDriveTypeW, GetLogicalDrives,
    },
    UI::Shell::{
        FOLDERID_CommonStartup, FOLDERID_Desktop, FOLDERID_Downloads, FOLDERID_LocalAppData,
        FOLDERID_ProgramData, FOLDERID_RoamingAppData, FOLDERID_Startup,
    },
};

use crate::{audit, native, signatures};

pub const MAX_FILE: u64 = 128 * 1024 * 1024;
const MAX_RULE_BYTES: u64 = 32 * 1024 * 1024;
const ARCHIVE_ENTRY: u64 = 12 * 1024 * 1024;
const ARCHIVE_TOTAL: u64 = 32 * 1024 * 1024;
const ARCHIVE_COUNT: usize = 128;

#[derive(Clone, Debug)]
pub enum Target {
    Quick,
    Full,
    Path(PathBuf),
}

impl Target {
    pub fn title(&self) -> &'static str {
        match self {
            Self::Quick => "Análisis rápido",
            Self::Full => "Discos locales",
            Self::Path(_) => "Análisis personalizado",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Known,
    Archive,
    Review,
}

impl fmt::Display for Confidence {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Known => "Firma SHA-256",
            Self::Archive => "Firma dentro de un ZIP",
            Self::Review => "Indicio para revisar",
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Detection {
    pub path: PathBuf,
    pub sha256: String,
    pub bytes: u64,
    pub confidence: Confidence,
    pub labels: Vec<String>,
}

#[derive(Default)]
pub struct Progress {
    pub cancelled: AtomicBool,
    pub cleaning: AtomicBool,
    scanned: AtomicUsize,
    skipped: AtomicUsize,
    errors: AtomicUsize,
    limited: AtomicUsize,
}

#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct Counts {
    pub scanned: usize,
    pub skipped: usize,
    pub errors: usize,
    pub limited: usize,
}

impl Progress {
    pub fn counts(&self) -> Counts {
        Counts {
            scanned: self.scanned.load(Relaxed),
            skipped: self.skipped.load(Relaxed),
            errors: self.errors.load(Relaxed),
            limited: self.limited.load(Relaxed),
        }
    }
}

#[derive(Serialize)]
pub struct ResultSet {
    pub mode: &'static str,
    pub counts: Counts,
    pub cancelled: bool,
    pub elapsed_seconds: f64,
    pub detections: Vec<Detection>,
}

pub fn run(target: &Target, progress: &Progress) -> Result<ResultSet, String> {
    let start = std::time::Instant::now();
    let hashes = &*signatures::HASHES;
    let (roots, explicit_file) = match target {
        Target::Quick => (quick_roots(), false),
        Target::Full => (fixed_drives(), false),
        Target::Path(path) => {
            let meta = fs::symlink_metadata(path)
                .map_err(|error| format!("No se pudo consultar la ruta elegida. {error}"))?;
            if meta.file_attributes() & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_OFFLINE) != 0
            {
                return Err(
                    "La ruta elegida es un enlace, un punto de reanálisis o un archivo remoto."
                        .into(),
                );
            }
            (vec![path.clone()], meta.is_file())
        }
    };
    if roots.is_empty() {
        return Err("No se encontraron rutas locales para revisar.".into());
    }

    let exclusions = Exclusions::new();
    let quick = matches!(target, Target::Quick);
    let paths = roots.iter().flat_map(|root| {
        let walk = WalkDir::new(root)
            .follow_links(false)
            .follow_root_links(false)
            .max_depth(if quick { 6 } else { usize::MAX });
        walk.into_iter()
            .filter_entry(|entry| {
                if progress.cancelled.load(Relaxed) {
                    return false;
                }
                if let Err(reason) = exclusions.allow(entry) {
                    if reason {
                        progress.skipped.fetch_add(1, Relaxed);
                    }
                    return false;
                }
                true
            })
            .filter_map(|entry| match entry {
                Ok(entry) if entry.file_type().is_file() => Some(entry.into_path()),
                Ok(_) => None,
                Err(_) => {
                    progress.errors.fetch_add(1, Relaxed);
                    None
                }
            })
    });
    // Keeping this set inside the parallel iterator only for the overlapping quick roots
    // avoids retaining one path per file on a deep scan.
    let mut visited = HashSet::new();
    let threads = std::thread::available_parallelism().map_or(2, |value| value.get().min(4));
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .build()
        .map_err(|error| error.to_string())?;
    let mut detections = pool.install(|| {
        paths
            .take_while(|_| !progress.cancelled.load(Relaxed))
            .filter(|path| !quick || visited.insert(path.to_string_lossy().to_ascii_lowercase()))
            .par_bridge()
            .filter_map(|path| {
                if progress.cancelled.load(Relaxed) {
                    return None;
                }
                match examine(&path, explicit_file, !quick, hashes, progress) {
                    Ok(detection) => detection,
                    Err(_) => {
                        progress.errors.fetch_add(1, Relaxed);
                        None
                    }
                }
            })
            .collect::<Vec<_>>()
    });
    // Un indicio heurístico en un ejecutable firmado por su fabricante es casi siempre un falso
    // positivo (navegadores, apps con WebView). Las coincidencias exactas de firma se mantienen.
    detections.retain(|detection| {
        detection.confidence != Confidence::Review
            || !is_pe_name(&detection.path)
            || !(native::is_store_app(&detection.path) || native::has_valid_signature(&detection.path))
    });
    detections.sort_by(|left, right| left.path.cmp(&right.path));
    Ok(ResultSet {
        mode: target.title(),
        counts: progress.counts(),
        cancelled: progress.cancelled.load(Relaxed),
        elapsed_seconds: start.elapsed().as_secs_f64(),
        detections,
    })
}

fn quick_roots() -> Vec<PathBuf> {
    let mut paths = [
        FOLDERID_Downloads,
        FOLDERID_Desktop,
        FOLDERID_Startup,
        FOLDERID_CommonStartup,
        FOLDERID_LocalAppData,
        FOLDERID_RoamingAppData,
        FOLDERID_ProgramData,
    ]
    .iter()
    .filter_map(|id| native::known_folder(id).ok())
    .collect::<Vec<_>>();
    paths.push(std::env::temp_dir());
    paths.extend(native::process_images());
    paths.sort();
    paths.dedup();
    paths
}

fn fixed_drives() -> Vec<PathBuf> {
    let bitset = unsafe { GetLogicalDrives() };
    (0..26)
        .filter(|index| bitset & (1 << index) != 0)
        .filter_map(|index| {
            let root = format!("{}:\\", char::from(b'A' + index as u8));
            (unsafe { GetDriveTypeW(native::wide(&root).as_ptr()) } == 3)
                .then(|| PathBuf::from(root))
        })
        .collect()
}

struct Exclusions {
    own_path: Option<PathBuf>,
    vault: Option<PathBuf>,
}

impl Exclusions {
    fn new() -> Self {
        Self {
            own_path: std::env::current_exe().ok(),
            vault: native::known_folder(&FOLDERID_LocalAppData)
                .ok()
                .map(|path| path.join(r"LapiDefender\Quarantine")),
        }
    }

    fn allow(&self, entry: &DirEntry) -> Result<(), bool> {
        let path = entry.path();
        let metadata = entry.metadata().map_err(|_| true)?;
        if metadata.file_attributes() & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_OFFLINE) != 0
        {
            return Err(true);
        }
        if self
            .vault
            .as_deref()
            .is_some_and(|vault| same_path(path, vault))
        {
            return Err(false);
        }
        if entry.file_type().is_dir() {
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if matches!(name.as_str(), "$recycle.bin" | "system volume information") {
                return Err(true);
            }
            return Ok(());
        }
        if !entry.file_type().is_file()
            || self
                .own_path
                .as_deref()
                .is_some_and(|own| same_path(path, own))
        {
            return Err(false);
        }
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if matches!(
            name.as_str(),
            "cookies"
                | "cookies-journal"
                | "login data"
                | "login data-journal"
                | "login data for account"
                | "key4.db"
                | "key3.db"
                | "logins.json"
                | "cookies.sqlite"
                | "cookies.sqlite-wal"
                | "cookies.sqlite-shm"
                | "pagefile.sys"
                | "hiberfil.sys"
                | "swapfile.sys"
        ) {
            return Err(true);
        }
        if path
            .extension()
            .is_some_and(|value| value.eq_ignore_ascii_case("lq"))
        {
            return Err(false);
        }
        Ok(())
    }
}

fn is_pe_name(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|ext| ext.to_str()).map(str::to_ascii_lowercase).as_deref(),
        Some("exe" | "dll" | "sys" | "scr" | "com" | "ocx" | "cpl")
    )
}

pub fn same_path(left: &Path, right: &Path) -> bool {
    left.as_os_str().eq_ignore_ascii_case(right.as_os_str())
}

pub fn open_local_file(path: &Path, removable: bool) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options
        .access_mode(if removable {
            GENERIC_READ | DELETE
        } else {
            GENERIC_READ
        })
        .share_mode(if removable { 0 } else { FILE_SHARE_READ })
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN);
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.file_attributes() & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_OFFLINE) != 0
    {
        return Err(io::Error::other(
            "El archivo ya no es local o cambió por un enlace.",
        ));
    }
    Ok(file)
}

fn executable_name(name: &str) -> bool {
    matches!(
        name.rsplit_once('.')
            .map(|(_, ext)| ext.to_ascii_lowercase())
            .as_deref(),
        Some(
            "exe"
                | "dll"
                | "sys"
                | "scr"
                | "com"
                | "cpl"
                | "ocx"
                | "msi"
                | "msp"
                | "lnk"
                | "ps1"
                | "psm1"
                | "bat"
                | "cmd"
                | "vbs"
                | "vbe"
                | "js"
                | "jse"
                | "wsf"
                | "wsh"
                | "hta"
                | "zip"
                | "jar"
                | "iso"
                | "img"
                | "7z"
                | "rar"
                | "doc"
                | "docm"
                | "dotm"
                | "xls"
                | "xlsm"
                | "xlam"
                | "pptm"
                | "html"
                | "htm"
                | "svg"
                | "bin"
                | "dat"
                | "tmp"
                | "url"
        )
    )
}

fn script_name(name: &str) -> bool {
    matches!(
        name.rsplit_once('.')
            .map(|(_, ext)| ext.to_ascii_lowercase())
            .as_deref(),
        Some("ps1" | "psm1" | "bat" | "cmd" | "vbs" | "vbe" | "js" | "jse" | "wsf" | "wsh" | "hta")
    )
}

fn recognizable(data: &[u8]) -> bool {
    data.starts_with(b"MZ")
        || data.starts_with(b"PK\x03\x04")
        || data.starts_with(&[0xd0, 0xcf, 0x11, 0xe0])
        || data.starts_with(b"7z\xbc\xaf\x27\x1c")
        || data.starts_with(b"Rar!\x1a\x07")
}

fn examine(
    path: &Path,
    explicit_file: bool,
    inspect_magic: bool,
    hashes: &HashMap<&str, &str>,
    progress: &Progress,
) -> io::Result<Option<Detection>> {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let targeted = explicit_file || executable_name(&name);
    if !targeted && !inspect_magic && path.extension().is_some() {
        return Ok(None);
    }
    let mut file = open_local_file(path, false)?;
    let length = file.metadata()?.len();
    if length == 0 {
        return Ok(None);
    }
    if length > MAX_FILE {
        progress.skipped.fetch_add(1, Relaxed);
        return Ok(None);
    }
    if !targeted {
        let mut header = [0; 8];
        let read = file.read(&mut header)?;
        if !recognizable(&header[..read]) {
            return Ok(None);
        }
        file.seek(SeekFrom::Start(0))?;
    }
    if length > MAX_RULE_BYTES {
        let digest = hash_stream(&mut file)?;
        progress.scanned.fetch_add(1, Relaxed);
        progress.limited.fetch_add(1, Relaxed);
        return Ok(hashes.get(digest.as_str()).map(|family| Detection {
            path: path.into(),
            sha256: digest,
            bytes: length,
            confidence: Confidence::Known,
            labels: vec![format!("{family} · ESET")],
        }));
    }

    let mut bytes = Vec::with_capacity(length as usize);
    file.take(MAX_RULE_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != length {
        return Err(io::Error::other("El archivo cambió durante la lectura."));
    }
    progress.scanned.fetch_add(1, Relaxed);
    let sha256 = digest(&bytes);
    let mut finding = classify(&name, &bytes, &sha256, hashes);
    if finding.is_none() && bytes.starts_with(b"PK\x03\x04") {
        finding = examine_zip(&bytes, hashes, progress);
    }
    if bytes.starts_with(b"7z\xbc\xaf\x27\x1c") || bytes.starts_with(b"Rar!\x1a\x07") {
        progress.limited.fetch_add(1, Relaxed);
    }
    Ok(finding.map(|(confidence, labels)| Detection {
        path: path.into(),
        sha256,
        bytes: length,
        confidence,
        labels,
    }))
}

fn classify(
    name: &str,
    bytes: &[u8],
    sha256: &str,
    hashes: &HashMap<&str, &str>,
) -> Option<(Confidence, Vec<String>)> {
    if let Some(family) = hashes.get(sha256) {
        return Some((Confidence::Known, vec![format!("{family} · ESET")]));
    }
    let markers = signatures::pe_signals(bytes);
    if !markers.is_empty() {
        return Some((Confidence::Review, markers));
    }
    if script_name(name) && bytes.len() <= 256 * 1024 {
        let script = if let Some(content) = bytes.strip_prefix(&[0xff, 0xfe]) {
            let decoded = content
                .as_chunks::<2>()
                .0
                .iter()
                .copied()
                .map(u16::from_le_bytes)
                .collect::<Vec<_>>();
            String::from_utf16(&decoded).ok()
        } else {
            std::str::from_utf8(bytes).ok().map(str::to_owned)
        };
        if let Some(script) = script {
            let signals = audit::signals(&script, false);
            if !signals.is_empty() {
                return Some((Confidence::Review, signals));
            }
        }
    }
    None
}

fn examine_zip(
    bytes: &[u8],
    hashes: &HashMap<&str, &str>,
    progress: &Progress,
) -> Option<(Confidence, Vec<String>)> {
    let mut archive = match zip::ZipArchive::new(Cursor::new(bytes)) {
        Ok(archive) => archive,
        Err(_) => {
            progress.limited.fetch_add(1, Relaxed);
            return None;
        }
    };
    let mut limited = archive.len() > ARCHIVE_COUNT;
    let mut used = 0;
    let mut findings = Vec::new();
    let mut confirmed = false;
    for index in 0..archive.len().min(ARCHIVE_COUNT) {
        if progress.cancelled.load(Relaxed) {
            break;
        }
        let entry = match archive.by_index(index) {
            Ok(entry) => entry,
            Err(_) => {
                limited = true;
                continue;
            }
        };
        if entry.is_dir() {
            continue;
        }
        let length = entry.size();
        if length == 0 {
            continue;
        }
        if length > ARCHIVE_ENTRY || used + length > ARCHIVE_TOTAL {
            limited = true;
            continue;
        }
        used += length;
        let name = audit::safe_label(entry.name());
        let mut content = Vec::with_capacity(length as usize);
        if entry.take(length + 1).read_to_end(&mut content).is_err()
            || content.len() as u64 != length
        {
            limited = true;
            continue;
        }
        if content.starts_with(b"PK\x03\x04") {
            limited = true;
        }
        if let Some((confidence, labels)) = classify(&name, &content, &digest(&content), hashes) {
            confirmed |= confidence != Confidence::Review;
            findings.push(format!("ZIP · {name} · {}", labels.join(", ")));
        }
    }
    if limited {
        progress.limited.fetch_add(1, Relaxed);
    }
    if findings.is_empty() {
        return None;
    }
    // A ZIP may also contain good files, so even an exact member match requires review.
    Some((
        if confirmed {
            Confidence::Archive
        } else {
            Confidence::Review
        },
        findings,
    ))
}

pub fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

pub fn hash_stream(mut source: impl Read) -> io::Result<String> {
    let mut hash = Sha256::new();
    io::copy(&mut source, &mut hash)?;
    Ok(format!("{:x}", hash.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_scan_distinguishes_exact_matches_and_clean_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("fixture.exe");
        let exact = b"bytes for the exact-match test";
        let digest = digest(exact);
        let hashes = HashMap::from([(digest.as_str(), "Prueba interna")]);
        let progress = Progress::default();
        fs::write(&file, exact).unwrap();
        assert_eq!(
            examine(&file, true, true, &hashes, &progress)
                .unwrap()
                .unwrap()
                .confidence,
            Confidence::Known
        );
        fs::write(&file, b"Ordinary test document").unwrap();
        assert!(
            examine(&file, true, true, &hashes, &progress)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn zip_is_inspected_without_extracting_and_cannot_auto_quarantine() {
        use std::io::Write;
        let body = b"synthetic data inside a zip";
        let digest = digest(body);
        let hashes = HashMap::from([(digest.as_str(), "Prueba interna")]);
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        zip.start_file("fixture.exe", zip::write::SimpleFileOptions::default())
            .unwrap();
        zip.write_all(body).unwrap();
        let data = zip.finish().unwrap().into_inner();
        let finding = examine_zip(&data, &hashes, &Progress::default()).unwrap();
        assert_eq!(finding.0, Confidence::Archive);
        assert!(finding.1[0].contains("fixture.exe"));
    }
}
