use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    mem::{size_of, zeroed},
    os::windows::{fs::MetadataExt, io::AsRawHandle},
    path::{Component, Path, PathBuf, Prefix},
};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use windows_sys::Win32::{
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, FILE_DISPOSITION_INFO,
        FileDispositionInfo, GetFileInformationByHandle, SetFileInformationByHandle,
    },
    UI::Shell::FOLDERID_LocalAppData,
};

use crate::{
    native,
    scan::{self, Detection, MAX_FILE},
};

const ENVELOPE: &[u8] = b"LapiDefender quarantine v1\n";
const METADATA: &str = "manifest.json";
const PAYLOAD: &str = "payload.lq";

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Entry {
    pub id: Uuid,
    pub recorded: DateTime<Utc>,
    pub detection: Detection,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    offline_volume: Option<String>,
}

impl Entry {
    pub fn original_exists(&self) -> bool {
        self.detection.path.try_exists().unwrap_or(true)
    }
}

pub fn root() -> io::Result<PathBuf> {
    Ok(native::known_folder(&FOLDERID_LocalAppData)?.join(r"LapiDefender\Quarantine"))
}

fn regular_directory(path: &Path) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::other(
            "La carpeta de cuarentena no es un directorio local normal.",
        ));
    }
    Ok(())
}

pub(crate) fn initialize_root(path: &Path) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("Ruta de cuarentena inválida"))?;
    for directory in [parent, path] {
        match fs::create_dir(directory) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        regular_directory(directory)?;
    }
    Ok(())
}

pub fn list() -> io::Result<Vec<Entry>> {
    list_at(&root()?)
}

fn list_at(vault: &Path) -> io::Result<Vec<Entry>> {
    if !vault.try_exists()? {
        return Ok(Vec::new());
    }
    regular_directory(vault)?;
    let mut entries = fs::read_dir(vault)?
        .filter_map(Result::ok)
        .filter_map(|file| Uuid::parse_str(&file.file_name().to_string_lossy()).ok())
        .filter_map(|id| read_entry(vault, id).ok())
        .collect::<Vec<_>>();
    entries.sort_by_key(|entry| std::cmp::Reverse(entry.recorded));
    Ok(entries)
}

fn read_entry(vault: &Path, id: Uuid) -> io::Result<Entry> {
    let directory = vault.join(id.to_string());
    regular_directory(&directory)?;
    let manifest = scan::open_local_file(&directory.join(METADATA), false)?;
    let entry: Entry =
        serde_json::from_reader(manifest.take(256 * 1024)).map_err(io::Error::other)?;
    if entry.id != id
        || !valid_local_path(&entry.detection.path)
        || entry.detection.sha256.len() != 64
        || entry.detection.bytes > MAX_FILE
    {
        return Err(io::Error::other("El registro de cuarentena no es válido."));
    }
    Ok(entry)
}

pub(crate) fn valid_local_path(path: &Path) -> bool {
    let mut parts = path.components();
    let Some(Component::Prefix(prefix)) = parts.next() else {
        return false;
    };
    if !matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
        || !matches!(parts.next(), Some(Component::RootDir))
    {
        return false;
    }
    let mut normal = false;
    for part in parts {
        let Component::Normal(value) = part else {
            return false;
        };
        if value.to_string_lossy().contains(':') {
            return false;
        }
        normal = true;
    }
    normal
}

fn allowed_source(path: &Path, vault: &Path) -> io::Result<()> {
    if !valid_local_path(path) {
        return Err(io::Error::other(
            "Solo se permite cuarentena de archivos locales.",
        ));
    }
    let windows = fs::canonicalize(native::windows_dir()?)?;
    let own = std::env::current_exe().and_then(fs::canonicalize).ok();
    let vault = fs::canonicalize(vault)?;
    if path
        .ancestors()
        .any(|ancestor| scan::same_path(ancestor, &vault) || scan::same_path(ancestor, &windows))
        || own
            .as_deref()
            .is_some_and(|file| scan::same_path(path, file))
    {
        return Err(io::Error::other(
            "La ubicación está protegida. Revisá el hallazgo manualmente.",
        ));
    }
    Ok(())
}

pub fn isolate(detection: &Detection) -> io::Result<Entry> {
    isolate_at(&root()?, detection, None)
}

pub(crate) fn isolate_offline(detection: &Detection, volume: &str) -> io::Result<Entry> {
    isolate_at(&root()?, detection, Some(volume))
}

fn verify_offline_volume(path: &Path, expected: &str) -> io::Result<()> {
    if native::volume_id(path)? != expected
        || native::volume_id(&native::windows_dir()?)? == expected
    {
        return Err(io::Error::other(
            "Volvé a conectar el volumen original de recuperación.",
        ));
    }
    Ok(())
}

fn protected_boot_path(path: &Path) -> bool {
    path.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("efi"))
        || path.file_name().is_some_and(|name| name.eq_ignore_ascii_case("BCD"))
        || path.components().any(|component|
            matches!(component, Component::Normal(name) if name.eq_ignore_ascii_case("EFI")))
}

fn isolate_at(
    vault: &Path,
    detection: &Detection,
    offline_volume: Option<&str>,
) -> io::Result<Entry> {
    if !detection.confidence.can_isolate() {
        return Err(io::Error::other(
            "Hace falta una coincidencia de archivo para ponerlo en cuarentena.",
        ));
    }
    initialize_root(vault)?;
    let metadata = fs::symlink_metadata(&detection.path)?;
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::other("El archivo cambió por un enlace."));
    }
    let path = fs::canonicalize(&detection.path)?;
    allowed_source(&path, vault)?;
    if protected_boot_path(&path)
        || (offline_volume.is_none()
            && path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("sys")))
    {
        return Err(io::Error::other(
            "El archivo de arranque o controlador requiere revisión en Recuperación.",
        ));
    }
    let mut source = scan::open_local_file(&path, true)?;
    if let Some(volume) = offline_volume {
        verify_offline_volume(&path, volume)?;
        if native::file_volume_id(&source)? != volume {
            return Err(io::Error::other("Cambió el volumen del archivo."));
        }
    }
    let mut information: BY_HANDLE_FILE_INFORMATION = unsafe { zeroed() };
    if unsafe { GetFileInformationByHandle(source.as_raw_handle(), &mut information) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if information.nNumberOfLinks != 1 {
        return Err(io::Error::other(
            "El archivo tiene enlaces adicionales y requiere revisión manual.",
        ));
    }
    if source.metadata()?.len() != detection.bytes
        || detection.bytes == 0
        || detection.bytes > MAX_FILE
    {
        return Err(io::Error::other(
            "El tamaño cambió desde el análisis. Volvé a escanear el archivo.",
        ));
    }

    let mut entry = Entry {
        id: Uuid::new_v4(),
        recorded: Utc::now(),
        detection: detection.clone(),
        offline_volume: offline_volume.map(str::to_owned),
    };
    entry.detection.path = path;
    let directory = vault.join(entry.id.to_string());
    fs::create_dir(&directory)?;
    let saved = save_copy(&directory, &entry, &mut source);
    if let Err(error) = saved {
        let _ = fs::remove_file(directory.join(METADATA));
        let _ = fs::remove_file(directory.join(PAYLOAD));
        let _ = fs::remove_dir(&directory);
        return Err(error);
    }

    // Mark the same exclusively opened file for deletion only after its copy and
    // metadata are committed. Failures leave the original and the verified copy.
    let info = FILE_DISPOSITION_INFO { DeleteFile: 1 };
    let removed = unsafe {
        SetFileInformationByHandle(
            source.as_raw_handle(),
            FileDispositionInfo,
            (&info as *const FILE_DISPOSITION_INFO).cast(),
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    };
    if removed == 0 {
        return Err(io::Error::other(format!(
            "Se guardó una copia, pero Windows mantuvo el original. {}",
            io::Error::last_os_error()
        )));
    }
    drop(source);
    if entry.original_exists() {
        return Err(io::Error::other(
            "Se guardó una copia y todavía existe un archivo en la ruta original.",
        ));
    }
    Ok(entry)
}

fn save_copy(directory: &Path, entry: &Entry, source: &mut File) -> io::Result<()> {
    let mut payload = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(directory.join(PAYLOAD))?;
    payload.write_all(ENVELOPE)?;
    let digest = copy_and_hash(source.take(entry.detection.bytes + 1), &mut payload)?;
    if digest != entry.detection.sha256 {
        return Err(io::Error::other(
            "El contenido cambió desde el análisis. Volvé a escanear el archivo.",
        ));
    }
    payload.sync_all()?;
    let mut staged = tempfile::NamedTempFile::new_in(directory)?;
    serde_json::to_writer(staged.as_file_mut(), entry).map_err(io::Error::other)?;
    staged.as_file().sync_all()?;
    staged
        .persist_noclobber(directory.join(METADATA))
        .map_err(|error| error.error)?;
    Ok(())
}

fn copy_and_hash(mut source: impl Read, destination: &mut impl Write) -> io::Result<String> {
    let mut hash = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    loop {
        let count = source.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        destination.write_all(&buffer[..count])?;
        hash.update(&buffer[..count]);
    }
    Ok(format!("{:x}", hash.finalize()))
}

pub fn restore(id: Uuid) -> io::Result<()> {
    restore_at(&root()?, id)
}

fn restore_at(vault: &Path, id: Uuid) -> io::Result<()> {
    regular_directory(vault)?;
    let entry = read_entry(vault, id)?;
    let path = &entry.detection.path;
    if path.try_exists()? {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "La ruta original ya existe.",
        ));
    }
    let original_parent = path
        .parent()
        .ok_or_else(|| io::Error::other("Ruta original inválida."))?;
    let parent = fs::canonicalize(original_parent)?;
    if !scan::same_path(&parent, original_parent) {
        return Err(io::Error::other("La carpeta original cambió de ubicación."));
    }
    allowed_source(path, vault)?;
    if let Some(volume) = &entry.offline_volume {
        verify_offline_volume(&parent, volume)?;
    }

    let mut payload = scan::open_local_file(&vault.join(id.to_string()).join(PAYLOAD), false)?;
    if payload.metadata()?.len() != ENVELOPE.len() as u64 + entry.detection.bytes {
        return Err(io::Error::other("El respaldo tiene un tamaño inválido."));
    }
    let mut header = vec![0; ENVELOPE.len()];
    payload.read_exact(&mut header)?;
    if header != ENVELOPE {
        return Err(io::Error::other("El respaldo no pertenece a LapiDefender."));
    }
    let mut staged = tempfile::NamedTempFile::new_in(&parent)?;
    if let Some(volume) = &entry.offline_volume
        && native::file_volume_id(staged.as_file())? != *volume
    {
        return Err(io::Error::other("Cambió el volumen de restauración."));
    }
    let digest = copy_and_hash(payload, staged.as_file_mut())?;
    if digest != entry.detection.sha256 {
        return Err(io::Error::other(
            "El respaldo no coincide con el SHA-256 original.",
        ));
    }
    staged.as_file().sync_all()?;
    staged
        .persist_noclobber(path)
        .map_err(|error| error.error)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::Confidence;

    fn record(path: &Path, bytes: &[u8]) -> Detection {
        Detection {
            path: path.to_path_buf(),
            sha256: scan::digest(bytes),
            bytes: bytes.len() as u64,
            confidence: Confidence::Known,
            labels: vec!["Fixture interna".into()],
        }
    }

    #[test]
    fn quarantine_rechecks_then_restores_without_overwriting() {
        let temp = tempfile::tempdir().unwrap();
        let vault = temp.path().join("Quarantine");
        let sample = temp.path().join("sample.txt");
        let data = b"This is an inert test file";
        fs::write(&sample, data).unwrap();
        let entry = isolate_at(&vault, &record(&sample, data), None).unwrap();
        assert!(!sample.exists());
        assert_eq!(list_at(&vault).unwrap()[0].id, entry.id);
        fs::write(&sample, b"Other data").unwrap();
        assert!(restore_at(&vault, entry.id).is_err());
        assert_eq!(fs::read(&sample).unwrap(), b"Other data");
        fs::remove_file(&sample).unwrap();
        restore_at(&vault, entry.id).unwrap();
        assert_eq!(fs::read(&sample).unwrap(), data);
    }

    #[test]
    fn never_isolates_changed_content_or_heuristic_matches() {
        let temp = tempfile::tempdir().unwrap();
        let vault = temp.path().join("Quarantine");
        let sample = temp.path().join("changed.txt");
        fs::write(&sample, b"new bytes").unwrap();
        let mut detection = record(&sample, b"old bytes");
        assert!(isolate_at(&vault, &detection, None).is_err());
        assert_eq!(fs::read(&sample).unwrap(), b"new bytes");
        detection = record(&sample, b"new bytes");
        detection.confidence = Confidence::Review;
        assert!(isolate_at(&vault, &detection, None).is_err());
        assert!(list_at(&vault).unwrap().is_empty());
    }

    #[test]
    fn offline_quarantine_requires_the_original_volume() {
        let directory = std::env::current_dir().unwrap().join("target");
        let temp = tempfile::tempdir_in(directory).unwrap();
        let vault = temp.path().join("Quarantine");
        let sample = temp.path().join("sample.txt");
        let data = b"Inert data for a volume identity test";
        fs::write(&sample, data).unwrap();
        let detection = record(&sample, data);
        assert!(isolate_at(&vault, &detection, Some("wrong-volume")).is_err());
        assert!(sample.exists());
        let volume = native::volume_id(&sample).unwrap();
        if volume == native::volume_id(&native::windows_dir().unwrap()).unwrap() {
            assert!(isolate_at(&vault, &detection, Some(&volume)).is_err());
            return;
        }
        let entry = isolate_at(&vault, &detection, Some(&volume)).unwrap();
        assert!(!sample.exists());
        let manifest = vault.join(entry.id.to_string()).join(METADATA);
        let original = fs::read(&manifest).unwrap();
        let mut changed = entry.clone();
        changed.offline_volume = Some("wrong-volume".into());
        fs::write(&manifest, serde_json::to_vec(&changed).unwrap()).unwrap();
        assert!(restore_at(&vault, entry.id).is_err());
        assert!(!sample.exists());
        fs::write(&manifest, original).unwrap();
        restore_at(&vault, entry.id).unwrap();
        assert_eq!(fs::read(&sample).unwrap(), data);
    }
}
