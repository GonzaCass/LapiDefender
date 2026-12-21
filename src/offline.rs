use std::{
    collections::BTreeMap,
    fs,
    io::{self, Read, Seek, SeekFrom},
    os::windows::fs::MetadataExt,
    path::{Path, PathBuf},
};

use notatin::{
    cell_key_node::CellKeyNode, cell_value::CellValue, parser::Parser,
    parser_builder::ParserBuilder,
};
use serde::Serialize;
use walkdir::WalkDir;
use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

use crate::{
    audit::safe_label,
    definitions, native, quarantine, rules,
    scan::{self, Confidence, Detection},
    signatures,
};

const SYSTEM: &str = r"System32\config\SYSTEM";
const DRIVERS: &str = r"System32\drivers";
const MAX_HIVE: u64 = 128 * 1024 * 1024;

#[derive(Clone, Copy)]
pub enum Mode {
    Windows,
    Efi,
}

#[derive(Serialize)]
pub struct Report {
    pub root: PathBuf,
    pub mode: &'static str,
    pub scanned: usize,
    pub skipped: usize,
    pub coverage: Vec<String>,
    pub findings: Vec<Finding>,
}

#[derive(Serialize)]
pub struct Finding {
    pub detection: Detection,
    pub references: Vec<String>,
    pub detail: &'static str,
    #[serde(skip)]
    pub approval: Option<Approval>,
}

#[derive(Clone)]
pub struct Approval {
    windows: PathBuf,
    volume: String,
    detection: Detection,
    area: Area,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Area {
    Driver,
    Staging,
    Boot,
}

struct WindowsVolume {
    windows: PathBuf,
    volume: String,
}

#[derive(Default)]
struct Services {
    by_image: BTreeMap<String, Vec<String>>,
    entries: usize,
    complete: bool,
    detail: String,
}

fn local_folder(path: &Path) -> io::Result<PathBuf> {
    if !native::on_local_drive(path) {
        return Err(io::Error::other(
            "Elegí una carpeta de una unidad local con letra asignada.",
        ));
    }
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::other(
            "La carpeta debe ser local y no ser un enlace.",
        ));
    }
    fs::canonicalize(path)
}

fn is_inside(path: &Path, root: &Path) -> bool {
    path.ancestors()
        .any(|ancestor| scan::same_path(ancestor, root))
}

fn inside_volume(path: &Path, root: &Path, volume: &str) -> io::Result<PathBuf> {
    let path = fs::canonicalize(path)?;
    if !is_inside(&path, root) || native::volume_id(&path)? != volume {
        return Err(io::Error::other(
            "La ruta salió de la instalación seleccionada.",
        ));
    }
    Ok(path)
}

fn windows_volume(input: &Path) -> io::Result<WindowsVolume> {
    let base = local_folder(input)?;
    let candidate = if base
        .file_name()
        .is_some_and(|name| name.eq_ignore_ascii_case("Windows"))
    {
        base
    } else {
        local_folder(&base.join("Windows"))?
    };
    let volume = native::volume_id(&candidate)?;
    if volume == native::volume_id(&native::windows_dir()?)? {
        return Err(io::Error::other(
            "Elegí el volumen de la otra instalación. El volumen del Windows activo está protegido.",
        ));
    }
    for relative in [SYSTEM, r"System32\ntoskrnl.exe"] {
        let file = candidate.join(relative);
        inside_volume(&file, &candidate, &volume)
            .and_then(|_| scan::open_local_file(&file, false))
            .map_err(|error| {
                io::Error::other(format!(
                    "No se pudo validar la instalación de Windows ({relative}). {error}"
                ))
            })?;
    }
    Ok(WindowsVolume {
        windows: candidate,
        volume,
    })
}

fn value(node: &CellKeyNode, name: &str) -> Option<CellValue> {
    node.get_value(name).map(|value| value.get_content().0)
}

fn control_set(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower
        .strip_prefix("controlset")
        .is_some_and(|part| part.len() == 3 && part.bytes().all(|byte| byte.is_ascii_digit()))
}

fn image_name(image: &str) -> Option<String> {
    let image = image.trim().trim_start_matches('"').to_ascii_lowercase();
    let end = image
        .match_indices(".sys")
        .find(|(index, _)| {
            image
                .as_bytes()
                .get(index + 4)
                .is_none_or(|byte| byte.is_ascii_whitespace() || *byte == b'"')
        })?
        .0
        + 4;
    let name = image[..end].rsplit(['\\', '/']).next()?.trim();
    (!name.is_empty() && !name.contains([':', '%', '"'])).then(|| name.to_owned())
}

fn collect_services(parser: &mut Parser, clean_snapshot: bool) -> io::Result<Services> {
    let mut report = Services {
        complete: clean_snapshot,
        ..Default::default()
    };
    let mut root = parser
        .get_root_key()
        .map_err(io::Error::other)?
        .ok_or_else(|| io::Error::other("La copia SYSTEM no contiene una raíz reconocible."))?;
    let sets = root
        .read_sub_keys(parser)
        .into_iter()
        .filter(|key| control_set(&key.key_name))
        .collect::<Vec<_>>();
    if sets.is_empty() {
        return Err(io::Error::other(
            "No se encontraron conjuntos de control en SYSTEM.",
        ));
    }
    report.complete &= !root.logs.has_logs();
    for mut set in sets {
        let Some(mut entries) = set.get_sub_key_by_path(parser, "Services") else {
            report.complete = false;
            continue;
        };
        let services = entries.read_sub_keys(parser);
        report.complete &= !set.logs.has_logs() && !entries.logs.has_logs() && !services.is_empty();
        for service in services {
            let kind = value(&service, "Type");
            report.complete &= !service.logs.has_logs() && matches!(kind, Some(CellValue::U32(_)));
            let is_driver = matches!(kind, Some(CellValue::U32(kind)) if kind & 3 != 0);
            let name = match value(&service, "ImagePath") {
                Some(CellValue::String(image)) => {
                    let filename = image_name(&image);
                    if is_driver && filename.is_none() {
                        report.complete = false;
                    }
                    filename
                }
                None if is_driver => Some(format!("{}.sys", service.key_name.to_ascii_lowercase())),
                Some(_) if is_driver => {
                    report.complete = false;
                    None
                }
                _ => None,
            };
            let Some(name) = name else {
                continue;
            };
            report.entries += 1;
            let start = match value(&service, "Start") {
                Some(CellValue::U32(0)) => "arranque",
                Some(CellValue::U32(1)) => "inicio del sistema",
                Some(CellValue::U32(2)) => "automático",
                Some(CellValue::U32(3)) => "bajo demanda",
                Some(CellValue::U32(4)) => "deshabilitado",
                _ => "inicio sin verificar",
            };
            report
                .by_image
                .entry(name)
                .or_default()
                .push(safe_label(&format!(
                    "{}\\Services\\{} · {start}",
                    set.key_name, service.key_name
                )));
        }
    }
    if parser.get_parse_logs().has_logs() {
        report.complete = false;
    }
    report.detail = if report.complete {
        format!(
            "SYSTEM · {} referencias a controladores · lectura de los conjuntos de control",
            report.entries
        )
    } else {
        format!(
            "SYSTEM · {} referencias a controladores · lectura parcial; el aislamiento de controladores queda deshabilitado",
            report.entries
        )
    };
    Ok(report)
}

fn read_services(installed: &WindowsVolume) -> io::Result<Services> {
    let hive = inside_volume(
        &installed.windows.join(SYSTEM),
        &installed.windows,
        &installed.volume,
    )?;
    let mut file = scan::open_local_file(&hive, false)?;
    if native::file_volume_id(&file)? != installed.volume {
        return Err(io::Error::other(
            "El volumen cambió durante la lectura de SYSTEM.",
        ));
    }
    if file.metadata()?.len() > MAX_HIVE {
        return Err(io::Error::other("SYSTEM supera el límite de lectura."));
    }
    let mut header = [0u8; 12];
    file.read_exact(&mut header)?;
    if &header[..4] != b"regf" {
        return Err(io::Error::other("SYSTEM no tiene una cabecera válida."));
    }
    let clean_snapshot = header[4..8] == header[8..12];
    file.seek(SeekFrom::Start(0))?;
    // Read the committed hive as data. Pending transactions invalidate write eligibility.
    std::panic::catch_unwind(move || {
        let mut parser = ParserBuilder::from_file(file)
            .build()
            .map_err(io::Error::other)?;
        collect_services(&mut parser, clean_snapshot)
    })
    .map_err(|_| io::Error::other("El lector rechazó una estructura inválida de SYSTEM."))?
}

pub fn inspect(path: &Path, mode: Mode) -> io::Result<Report> {
    let automatic = definitions::snapshot();
    let (local_rules, rule_warning) = match rules::local() {
        Ok(local) => (local, None),
        Err(error) => (None, Some(format!("Reglas YARA locales: {error}"))),
    };
    match mode {
        Mode::Windows => {
            let installed = windows_volume(path)?;
            let mut report = Report {
                root: installed.windows.clone(),
                mode: "Windows montado",
                scanned: 0,
                skipped: 0,
                coverage: rule_warning.into_iter().collect(),
                findings: Vec::new(),
            };
            let services = read_services(&installed).unwrap_or_else(|error| Services {
                detail: format!("SYSTEM inaccesible: {error}"),
                ..Default::default()
            });
            report.coverage.push(services.detail.clone());
            for (relative, area, depth) in [
                (DRIVERS, Area::Driver, 1),
                (r"Boot\EFI", Area::Boot, 3),
                ("Temp", Area::Staging, 4),
            ] {
                let folder = installed.windows.join(relative);
                scan_area(
                    &mut report,
                    &folder,
                    &installed.volume,
                    area,
                    depth,
                    &services,
                    Some(&installed),
                    local_rules.as_ref(),
                    &automatic,
                );
            }
            Ok(report)
        }
        Mode::Efi => {
            let base = local_folder(path)?;
            let folder = if base
                .file_name()
                .is_some_and(|name| name.eq_ignore_ascii_case("EFI"))
            {
                base
            } else {
                local_folder(&base.join("EFI"))?
            };
            let mount = folder.parent().ok_or_else(|| {
                io::Error::other("La carpeta EFI debe estar en la raíz de la unidad.")
            })?;
            if mount.parent().is_some() {
                return Err(io::Error::other(
                    "Elegí la raíz del volumen EFI montado o su carpeta EFI.",
                ));
            }
            let volume = native::volume_id(&folder)?;
            if volume == native::volume_id(&native::windows_dir()?)? {
                return Err(io::Error::other(
                    "Elegí un volumen EFI independiente del Windows activo.",
                ));
            }
            let mut report = Report {
                root: folder.clone(),
                mode: "EFI montada · solo lectura",
                scanned: 0,
                skipped: 0,
                coverage: rule_warning.into_iter().collect(),
                findings: Vec::new(),
            };
            scan_area(
                &mut report,
                &folder,
                &volume,
                Area::Boot,
                8,
                &Services::default(),
                None,
                local_rules.as_ref(),
                &automatic,
            );
            Ok(report)
        }
    }
}

fn scan_area(
    report: &mut Report,
    folder: &Path,
    volume: &str,
    area: Area,
    depth: usize,
    services: &Services,
    installed: Option<&WindowsVolume>,
    local_rules: Option<&rules::Rules>,
    automatic: &definitions::Snapshot,
) {
    let root = installed.map_or(folder, |target| target.windows.as_path());
    let canonical = local_folder(folder).and_then(|path| inside_volume(&path, root, volume));
    let Ok(folder) = canonical else {
        report.coverage.push(format!(
            "{} · carpeta ausente o inaccesible",
            folder.display()
        ));
        return;
    };
    let (start, skipped) = (report.scanned, report.skipped);
    let mut partial = 0;
    let mut walker = WalkDir::new(&folder)
        .follow_links(false)
        .follow_root_links(false)
        .max_depth(depth)
        .into_iter();
    for index in 0.. {
        let Some(item) = walker.next() else {
            break;
        };
        if index >= 12_000 {
            report.skipped += 1;
            break;
        }
        let Ok(item) = item else {
            report.skipped += 1;
            continue;
        };
        if !item
            .metadata()
            .is_ok_and(|metadata| metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0)
        {
            if item.file_type().is_dir() {
                walker.skip_current_dir();
            }
            report.skipped += 1;
            continue;
        }
        if !item.file_type().is_file() || !accepted_file(item.path(), area) {
            continue;
        }
        let read = inside_volume(item.path(), &folder, volume).and_then(|path| {
            let file = scan::open_local_file(&path, false)?;
            if native::file_volume_id(&file)? != volume {
                return Err(io::Error::other("El volumen cambió durante la lectura."));
            }
            let length = file.metadata()?.len();
            if length == 0 || length > scan::MAX_FILE {
                return Err(io::Error::other("Límite de archivo"));
            }
            if length > scan::MAX_RULE_BYTES {
                return Ok((
                    path,
                    length,
                    scan::hash_stream(file.take(length + 1))?,
                    None,
                ));
            }
            let bytes = scan::read_rule_bytes(file, length)?;
            let hash = scan::digest(&bytes);
            Ok((path, length, hash, Some(bytes)))
        });
        let Ok((path, length, hash, bytes)) = read else {
            report.skipped += 1;
            continue;
        };
        report.scanned += 1;
        let (confidence, labels) = if let Some(family) = family(&hash) {
            (
                Confidence::Known,
                vec![format!("{family} · {}", signatures::source(family))],
            )
        } else if let Some(family) = automatic.label(&hash) {
            (
                Confidence::Imported,
                vec![format!(
                    "{family} · ESET Research (actualización automática)"
                )],
            )
        } else if let Some(bytes) = bytes {
            let (labels, complete) = rules::matches(&bytes, local_rules);
            partial += usize::from(!complete);
            if labels.is_empty() {
                continue;
            }
            (Confidence::Pattern, labels)
        } else {
            partial += 1;
            continue;
        };
        let name = path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_ascii_lowercase();
        let references = services.by_image.get(&name).cloned().unwrap_or_default();
        let detail = match area {
            Area::Boot => "Componente de arranque. Revisalo en el entorno de recuperación.",
            _ if confidence == Confidence::Pattern => {
                "Coincidencia de una regla YARA. Requiere revisión manual."
            }
            _ if confidence == Confidence::Imported => {
                "Huella del catálogo actualizado. Requiere revisión manual."
            }
            Area::Driver if !services.complete => "La cobertura de SYSTEM es parcial.",
            Area::Driver if !references.is_empty() => {
                "El controlador tiene referencias registradas. Requiere una reparación específica."
            }
            Area::Staging if name.ends_with(".sys") => {
                "Controlador en una carpeta temporal. Requiere revisión manual."
            }
            _ => "Archivo con huella conocida. Puede aislarse con respaldo.",
        };
        let detection = Detection {
            path,
            sha256: hash,
            bytes: length,
            confidence,
            labels,
        };
        let approval = installed
            .filter(|_| confidence == Confidence::Known && eligible(area, services, &name))
            .map(|installed| Approval {
                windows: installed.windows.clone(),
                volume: installed.volume.clone(),
                detection: detection.clone(),
                area,
            });
        report.findings.push(Finding {
            detection,
            references,
            detail,
            approval,
        });
    }
    report.coverage.push(format!(
        "{} · {} examinados · {} omitidos · {} con análisis parcial",
        folder.display(),
        report.scanned - start,
        report.skipped - skipped,
        partial,
    ));
}

fn eligible(area: Area, services: &Services, name: &str) -> bool {
    (area == Area::Staging && !name.ends_with(".sys"))
        || (area == Area::Driver && services.complete && !services.by_image.contains_key(name))
}

fn accepted_file(path: &Path, area: Area) -> bool {
    let ext = path
        .extension()
        .unwrap_or_default()
        .to_string_lossy()
        .to_ascii_lowercase();
    match area {
        Area::Driver => ext == "sys",
        Area::Staging => matches!(
            ext.as_str(),
            "exe" | "dll" | "sys" | "msi" | "tmp" | "bin" | "ps1"
        ),
        Area::Boot => {
            ext == "efi"
                || path
                    .file_name()
                    .is_some_and(|name| name.eq_ignore_ascii_case("BCD"))
        }
    }
}

fn family(hash: &str) -> Option<&'static str> {
    signatures::HASHES.get(hash).copied()
}

pub fn isolate(approval: &Approval) -> io::Result<quarantine::Entry> {
    let installed = windows_volume(&approval.windows)?;
    if installed.volume != approval.volume
        || !scan::same_path(&installed.windows, &approval.windows)
    {
        return Err(io::Error::other("El volumen cambió desde el análisis."));
    }
    let relative = match approval.area {
        Area::Driver => DRIVERS,
        Area::Staging => "Temp",
        Area::Boot => return Err(io::Error::other("La zona de arranque es de solo lectura.")),
    };
    let root = inside_volume(
        &installed.windows.join(relative),
        &installed.windows,
        &installed.volume,
    )?;
    let path = inside_volume(&approval.detection.path, &root, &installed.volume)?;
    if !scan::same_path(&path, &approval.detection.path)
        || !accepted_file(&path, approval.area)
        || family(&approval.detection.sha256).is_none()
    {
        return Err(io::Error::other(
            "El archivo dejó de cumplir los requisitos de aislamiento.",
        ));
    }
    let name = path
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_ascii_lowercase();
    if approval.area == Area::Driver {
        let services = read_services(&installed)?;
        if !eligible(approval.area, &services, &name) {
            return Err(io::Error::other(
                "SYSTEM cambió o el controlador tiene referencias registradas. Volvé a analizar.",
            ));
        }
    } else if !eligible(approval.area, &Services::default(), &name) {
        return Err(io::Error::other("Este archivo requiere revisión manual."));
    }
    // The quarantine checks the hash again on the exclusively opened file.
    quarantine::isolate_offline(&approval.detection, &installed.volume)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_control_set_from_disposable_windows_hive() {
        use windows_sys::Win32::System::Registry::{
            KEY_ALL_ACCESS, REG_PROCESS_APPKEY, RegFlushKey, RegLoadAppKeyW,
        };
        use winreg::RegKey;

        let directory = tempfile::tempdir().unwrap();
        let windows = fs::canonicalize(directory.path()).unwrap();
        let hive = windows.join(SYSTEM);
        fs::create_dir_all(hive.parent().unwrap()).unwrap();
        let mut raw = std::ptr::null_mut();
        // This creates a private fixture file. The scanner reads it after the handle is closed.
        let status = unsafe {
            RegLoadAppKeyW(
                native::wide(&hive).as_ptr(),
                &mut raw,
                KEY_ALL_ACCESS,
                REG_PROCESS_APPKEY,
                0,
            )
        };
        assert_eq!(status, 0);
        {
            let root = RegKey::predef(raw as isize);
            let (driver, _) = root
                .create_subkey(r"ControlSet001\Services\Fixture")
                .unwrap();
            driver.set_value("Type", &1u32).unwrap();
            driver.set_value("Start", &0u32).unwrap();
            driver
                .set_value("ImagePath", &r"\SystemRoot\System32\drivers\fixture.sys")
                .unwrap();
            assert_eq!(unsafe { RegFlushKey(raw) }, 0);
        }
        let volume = native::volume_id(&windows).unwrap();
        let services = read_services(&WindowsVolume { windows, volume }).unwrap();
        assert!(services.complete, "{}", services.detail);
        assert_eq!(services.by_image["fixture.sys"].len(), 1);
        assert!(!eligible(Area::Driver, &services, "fixture.sys"));
    }

    #[test]
    fn registered_drivers_and_boot_files_are_never_eligible() {
        let mut registry = Services {
            complete: true,
            ..Default::default()
        };
        registry
            .by_image
            .insert("example.sys".into(), vec!["registered".into()]);
        assert!(!eligible(Area::Driver, &registry, "example.sys"));
        assert!(eligible(Area::Driver, &registry, "orphan.sys"));
        assert!(!eligible(Area::Boot, &registry, "boot.efi"));
        registry.complete = false;
        assert!(!eligible(Area::Driver, &registry, "orphan.sys"));
    }

    #[test]
    fn classifies_control_sets_and_reference_names() {
        assert!(control_set("ControlSet001"));
        assert!(!control_set("CurrentControlSet"));
        assert_eq!(
            image_name(r#""\SystemRoot\System32\Drivers\My Filter.SYS" optional"#).as_deref(),
            Some("my filter.sys")
        );
        assert!(image_name(r"C:\driver.sys.exe").is_none());
        assert_eq!(
            signatures::HASHES
                .values()
                .filter(|&&family| family == "Indicador de BlackLotus")
                .count(),
            31
        );
    }
}
