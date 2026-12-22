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

use crate::{audit, definitions, native, rules, signatures};

pub const MAX_FILE: u64 = 128 * 1024 * 1024;
pub(crate) const MAX_RULE_BYTES: u64 = 32 * 1024 * 1024;
const ARCHIVE_ENTRY: u64 = 12 * 1024 * 1024;
const ARCHIVE_TOTAL: u64 = 32 * 1024 * 1024;
const ARCHIVE_COUNT: usize = 128;

#[derive(Clone, Debug)]
pub enum Target {
    Quick,
    Full,
    Paths(Vec<PathBuf>),
}

impl Target {
    pub fn title(&self) -> &'static str {
        match self {
            Self::Quick => "Análisis rápido",
            Self::Full => "Discos locales",
            Self::Paths(_) => "Análisis personalizado",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Known,
    Imported,
    Archive,
    Pattern,
    Review,
}

impl Confidence {
    pub fn can_isolate(self) -> bool {
        !matches!(self, Self::Pattern | Self::Review)
    }
}

impl fmt::Display for Confidence {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Known => "Firma SHA-256",
            Self::Imported => "Firma importada",
            Self::Archive => "Firma dentro de un ZIP",
            Self::Pattern => "Regla YARA",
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
    pub rules_warning: Option<String>,
}

struct FileSignatures<'a> {
    hashes: &'a HashMap<&'a str, &'a str>,
    imported: &'a signatures::Imported,
    rules: Option<&'a rules::Rules>,
    automatic: Option<&'a definitions::Snapshot>,
}

pub fn run(target: &Target, progress: &Progress) -> Result<ResultSet, String> {
    let start = std::time::Instant::now();
    let automatic = definitions::snapshot();
    let imported = signatures::local().map_err(|error| format!("Base local de firmas: {error}"))?;
    let (local_rules, rules_warning) = match rules::local() {
        Ok(local) => (local, None),
        Err(error) => (None, Some(format!("Reglas YARA locales: {error}"))),
    };
    let signatures = FileSignatures { hashes: &signatures::HASHES, imported: &imported, rules: local_rules.as_ref(), automatic: Some(&automatic) };
    let (roots, selected) = match target {
        Target::Quick => (quick_roots(), false),
        Target::Full => (fixed_drives(), false),
        Target::Paths(paths) => {
            for path in paths {
                let meta = fs::symlink_metadata(path)
                    .map_err(|error| format!("No se pudo consultar {}. {error}", path.display()))?;
                if meta.file_attributes() & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_OFFLINE) != 0 {
                    return Err(format!(
                        "{} es un enlace, un punto de reanálisis o un archivo remoto.",
                        path.display()
                    ));
                }
            }
            (paths.clone(), true)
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
                match examine(&path, selected, !quick, &signatures, progress) {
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
        rules_warning,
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
    if ["manifest.json", "prompt-default.json"].iter().any(|expected| name.eq_ignore_ascii_case(expected)) {
        return true;
    }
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
    selected: bool,
    inspect_magic: bool,
    signatures: &FileSignatures<'_>,
    progress: &Progress,
) -> io::Result<Option<Detection>> {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let targeted = selected || executable_name(&name);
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
        return Ok(match_hash(&digest, length, signatures).map(|(confidence, labels)| Detection {
            path: path.into(),
            sha256: digest,
            bytes: length,
            confidence,
            labels,
        }));
    }

    let bytes = read_rule_bytes(file, length)?;
    progress.scanned.fetch_add(1, Relaxed);
    let sha256 = digest(&bytes);
    let mut limited = bytes.starts_with(b"7z\xbc\xaf\x27\x1c") || bytes.starts_with(b"Rar!\x1a\x07");
    let mut finding = classify(&name, &bytes, &sha256, signatures, &mut limited);
    if !finding.as_ref().is_some_and(|(confidence, _)| confidence.can_isolate())
        && bytes.starts_with(b"PK\x03\x04")
        && let Some((confidence, mut labels)) = examine_zip(&bytes, signatures, progress, &mut limited)
    {
        let mut confidence = confidence;
        if let Some((original_confidence, original_labels)) = finding {
            if original_confidence == Confidence::Pattern && confidence == Confidence::Review {
                confidence = Confidence::Pattern;
            }
            labels.extend(original_labels);
        }
        finding = Some((confidence, labels));
    }
    if limited {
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

fn match_hash(
    sha256: &str,
    size: u64,
    signatures: &FileSignatures<'_>,
) -> Option<(Confidence, Vec<String>)> {
    if let Some(family) = signatures.hashes.get(sha256) {
        return Some((Confidence::Known, vec![format!("{family} · {}", crate::signatures::source(family))]));
    }
    if let Some(family) = signatures.automatic.and_then(|catalog| catalog.label(sha256)) {
        return Some((Confidence::Imported, vec![format!("{family} · ESET Research (actualización automática)")]));
    }
    signatures.imported.label(sha256, size).map(|label| (Confidence::Imported, vec![format!("{label} · base local")]))
}

fn classify(
    name: &str,
    bytes: &[u8],
    sha256: &str,
    signatures: &FileSignatures<'_>,
    limited: &mut bool,
) -> Option<(Confidence, Vec<String>)> {
    if let Some(finding) = match_hash(sha256, bytes.len() as u64, signatures) {
        return Some(finding);
    }
    let (labels, complete) = rules::matches(bytes, signatures.rules);
    *limited |= !complete;
    if !labels.is_empty() {
        return Some((Confidence::Pattern, labels));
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
    disguised(name).then(|| (Confidence::Review, vec!["Programa con doble extensión, simula ser un documento".into()]))
}

/// `factura.pdf.exe` se ve como `factura.pdf` porque Windows oculta la última extensión.
fn disguised(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    let mut parts = name.rsplit('.');
    let (last, previous) = (parts.next().unwrap_or_default(), parts.next().unwrap_or_default().trim_end());
    parts.next().is_some()
        && matches!(last, "exe" | "scr" | "com" | "pif" | "bat" | "cmd" | "vbs" | "js" | "hta")
        && matches!(previous, "pdf" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "txt" | "jpg" | "jpeg" | "png" | "mp3" | "mp4")
}

fn examine_zip(
    bytes: &[u8],
    signatures: &FileSignatures<'_>,
    progress: &Progress,
    limited: &mut bool,
) -> Option<(Confidence, Vec<String>)> {
    let mut archive = match zip::ZipArchive::new(Cursor::new(bytes)) {
        Ok(archive) => archive,
        Err(_) => {
            *limited = true;
            return None;
        }
    };
    *limited |= archive.len() > ARCHIVE_COUNT;
    let mut used = 0;
    let mut findings = Vec::new();
    let mut confirmed = false;
    let mut pattern = false;
    for index in 0..archive.len().min(ARCHIVE_COUNT) {
        if progress.cancelled.load(Relaxed) {
            break;
        }
        let entry = match archive.by_index(index) {
            Ok(entry) => entry,
            Err(_) => {
                *limited = true;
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
            *limited = true;
            continue;
        }
        used += length;
        let name = audit::safe_label(entry.name());
        let mut content = Vec::with_capacity(length as usize);
        if entry.take(length + 1).read_to_end(&mut content).is_err()
            || content.len() as u64 != length
        {
            *limited = true;
            continue;
        }
        if content.starts_with(b"PK\x03\x04") {
            *limited = true;
        }
        if let Some((confidence, labels)) = classify(&name, &content, &digest(&content), signatures, limited) {
            confirmed |= confidence == Confidence::Known;
            pattern |= confidence == Confidence::Pattern;
            findings.push(format!("ZIP · {name} · {}", labels.join(", ")));
        }
    }
    if findings.is_empty() {
        return None;
    }
    // A ZIP may also contain good files, so even an exact member match requires review.
    Some((
        if confirmed {
            Confidence::Archive
        } else if pattern {
            Confidence::Pattern
        } else {
            Confidence::Review
        },
        findings,
    ))
}

pub fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

pub(crate) fn read_rule_bytes(mut file: File, length: u64) -> io::Result<Vec<u8>> {
    debug_assert!(length <= MAX_RULE_BYTES);
    let mut bytes = Vec::with_capacity(length as usize);
    file.by_ref().take(length + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != length {
        return Err(io::Error::other("El archivo cambió durante la lectura."));
    }
    Ok(bytes)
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
        let imported = signatures::Imported::default();
        let signatures = FileSignatures { hashes: &hashes, imported: &imported, rules: None, automatic: None };
        fs::write(&file, exact).unwrap();
        assert_eq!(
            examine(&file, true, true, &signatures, &progress)
                .unwrap()
                .unwrap()
                .confidence,
            Confidence::Known
        );
        fs::write(&file, b"Ordinary test document").unwrap();
        assert!(
            examine(&file, true, true, &signatures, &progress)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn double_extensions_are_only_reported_on_programs() {
        assert!(disguised("Factura.PDF.exe") && disguised("foto.jpg   .scr"));
        assert!(!disguised("factura.pdf") && !disguised("setup.exe") && !disguised("pdf.exe") && !disguised("manual.pdf.lnk"));
    }

    #[test]
    fn zip_is_inspected_without_extracting_and_cannot_auto_quarantine() {
        use std::io::Write;
        let body = b"synthetic data inside a zip";
        let digest = digest(body);
        let hashes = HashMap::from([(digest.as_str(), "Prueba interna")]);
        let imported = signatures::Imported::default();
        let signatures = FileSignatures { hashes: &hashes, imported: &imported, rules: None, automatic: None };
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        zip.start_file("fixture.exe", zip::write::SimpleFileOptions::default())
            .unwrap();
        zip.write_all(body).unwrap();
        let data = zip.finish().unwrap().into_inner();
        let finding = examine_zip(&data, &signatures, &Progress::default(), &mut false).unwrap();
        assert_eq!(finding.0, Confidence::Archive);
        assert!(finding.1[0].contains("fixture.exe"));
    }

    #[test]
    fn yara_matches_are_reported_without_quarantine_eligibility() {
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("test.html");
        let hashes = HashMap::new();
        let imported = signatures::Imported::default();
        let signatures = FileSignatures { hashes: &hashes, imported: &imported, rules: None, automatic: None };
        fs::write(&file, b"<html> Test data: navigator.clipboard.writeText Win + R Ctrl + V").unwrap();
        let detection = examine(&file, false, false, &signatures, &Progress::default())
            .unwrap().unwrap();
        assert_eq!(detection.confidence, Confidence::Pattern);
        assert!(!detection.confidence.can_isolate());
        assert!(detection.labels[0].starts_with("YARA incluida"));
    }
}
