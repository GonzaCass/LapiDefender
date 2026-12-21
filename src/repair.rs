use std::{
    collections::{HashMap, HashSet},
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
    sync::Mutex,
};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use windows::{Win32::Foundation::VARIANT_BOOL, core::BSTR};
use windows_sys::Win32::{
    System::Environment::ExpandEnvironmentStringsW, UI::Shell::FOLDERID_LocalAppData,
};
use winreg::{
    RegKey, RegValue,
    enums::*,
    types::{FromRegValue, ToRegValue},
};

use crate::{
    audit::safe_label,
    native, quarantine,
    scan::{self, Confidence},
    signatures,
};

const STARTUP: [&str; 2] = [
    r"Software\Microsoft\Windows\CurrentVersion\Run",
    r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
];
const INTERNET: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
const BROWSERS: [(&str, &str, &str); 3] = [
    (
        "Chrome",
        r"Software\Policies\Google\Chrome",
        r"Google\Chrome\User Data",
    ),
    (
        "Edge",
        r"Software\Policies\Microsoft\Edge",
        r"Microsoft\Edge\User Data",
    ),
    (
        "Brave",
        r"Software\Policies\BraveSoftware\Brave",
        r"BraveSoftware\Brave-Browser\User Data",
    ),
];
const POLICIES: &[&str] = &[
    "HomepageLocation",
    "HomepageIsNewTabPage",
    "RestoreOnStartup",
    "DefaultSearchProviderSearchURL",
    "ProxyMode",
    "ProxyServer",
    "ProxyPacUrl",
    "ProxySettings",
    "NewTabPageLocation",
];
const LISTS: &[&str] = &["ExtensionInstallForcelist", "RestoreOnStartupURLs"];
static WRITES: Mutex<()> = Mutex::new(());

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
enum SavedValue {
    Text(Vec<u8>),
    Expand(Vec<u8>),
    Dword(Vec<u8>),
}

impl SavedValue {
    fn from_raw(value: RegValue) -> Option<Self> {
        if value.bytes.len() > 16_384 {
            return None;
        }
        match value.vtype {
            REG_SZ => Some(Self::Text(value.bytes)),
            REG_EXPAND_SZ => Some(Self::Expand(value.bytes)),
            REG_DWORD => Some(Self::Dword(value.bytes)),
            _ => None,
        }
    }

    fn raw(&self) -> RegValue {
        let (vtype, bytes) = match self {
            Self::Text(bytes) => (REG_SZ, bytes),
            Self::Expand(bytes) => (REG_EXPAND_SZ, bytes),
            Self::Dword(bytes) => (REG_DWORD, bytes),
        };
        RegValue {
            vtype,
            bytes: bytes.clone(),
        }
    }

    fn text(&self) -> Option<String> {
        String::from_reg_value(&self.raw()).ok()
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Patch {
    key: String,
    name: String,
    before: Option<SavedValue>,
    after: Option<SavedValue>,
}

#[derive(Clone, Serialize, Deserialize)]
pub enum Change {
    Registry(Patch),
    Task { path: String, digest: String },
}

#[derive(Serialize)]
pub struct OptionRow {
    pub title: String,
    pub detail: String,
    #[serde(skip)]
    pub patch: Change,
}

#[derive(Serialize, Deserialize)]
struct Journal {
    id: Uuid,
    at: DateTime<Utc>,
    change: Change,
}

#[derive(Serialize)]
pub struct Backup {
    pub id: Uuid,
    pub title: String,
    pub at: DateTime<Utc>,
    pub can_undo: bool,
    pub status: &'static str,
}

fn numbered(name: &str) -> bool {
    name.parse::<u32>()
        .is_ok_and(|number| number > 0 && number <= 10_000)
}

fn extension_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|ch| (b'a'..=b'p').contains(&ch))
}

impl Patch {
    fn valid(&self) -> bool {
        if self.before == self.after || self.name.contains('\0') || self.name.len() > 1024 {
            return false;
        }
        for value in [&self.before, &self.after].into_iter().flatten() {
            if value.raw().bytes.len() > 16_384 {
                return false;
            }
        }
        if self.key == INTERNET {
            return match self.name.as_str() {
                "ProxyEnable" => {
                    self.before == Some(SavedValue::Dword(1u32.to_le_bytes().to_vec()))
                        && self.after == Some(SavedValue::Dword(0u32.to_le_bytes().to_vec()))
                }
                "AutoConfigURL" => {
                    matches!(
                        self.before,
                        Some(SavedValue::Text(_) | SavedValue::Expand(_))
                    ) && self.after.is_none()
                }
                _ => false,
            };
        }
        if self.after.is_none() && self.before.is_some() {
            return STARTUP.contains(&self.key.as_str())
                || BROWSERS.iter().any(|(_, root, _)| {
                    (self.key == *root && POLICIES.contains(&self.name.as_str()))
                        || (numbered(&self.name)
                            && LISTS
                                .iter()
                                .any(|list| self.key == format!(r"{root}\{list}")))
                });
        }
        self.before.is_none()
            && numbered(&self.name)
            && BROWSERS
                .iter()
                .any(|(_, root, _)| self.key == format!(r"{root}\ExtensionInstallBlocklist"))
            && self
                .after
                .as_ref()
                .and_then(SavedValue::text)
                .is_some_and(|text| extension_id(&text))
    }
}

impl Change {
    fn valid(&self) -> bool {
        match self {
            Self::Registry(patch) => patch.valid(),
            Self::Task { path, digest } => {
                allowed_task(path)
                    && digest.len() == 64
                    && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
            }
        }
    }

    fn title(&self) -> String {
        match self {
            Self::Registry(patch) => safe_label(&format!(r"HKCU\{} [{}]", patch.key, patch.name)),
            Self::Task { path, .. } => safe_label(&format!("Tarea {path}")),
        }
    }
}

fn current(root: &RegKey, patch: &Patch) -> io::Result<Option<SavedValue>> {
    let result = root
        .open_subkey(&patch.key)
        .and_then(|key| key.get_raw_value(&patch.name));
    match result {
        Ok(raw) => SavedValue::from_raw(raw)
            .map(Some)
            .ok_or_else(|| io::Error::other("El valor cambió a otro tipo.")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn change(
    root: &RegKey,
    patch: &Patch,
    from: &Option<SavedValue>,
    to: &Option<SavedValue>,
) -> io::Result<()> {
    if &current(root, patch)? != from {
        return Err(io::Error::other(
            "La entrada cambió desde la revisión. Volvé a cargarla.",
        ));
    }
    if let Some(value) = to {
        let (key, _) = root.create_subkey_with_flags(&patch.key, KEY_SET_VALUE)?;
        key.set_raw_value(&patch.name, &value.raw())
    } else {
        root.open_subkey_with_flags(&patch.key, KEY_SET_VALUE)?
            .delete_value(&patch.name)
    }
}

fn journal_root() -> io::Result<PathBuf> {
    Ok(native::known_folder(&FOLDERID_LocalAppData)?.join(r"LapiDefender\Repairs"))
}

pub fn apply(change_request: &Change) -> io::Result<()> {
    let _guard = WRITES
        .lock()
        .map_err(|_| io::Error::other("Otra reparación se interrumpió."))?;
    if !change_request.valid() {
        return Err(io::Error::other(
            "La reparación está fuera del alcance permitido.",
        ));
    }
    let root = RegKey::predef(HKEY_CURRENT_USER);
    match change_request {
        Change::Registry(patch) if current(&root, patch)? != patch.before => {
            return Err(io::Error::other("La entrada cambió. Volvé a revisarla."));
        }
        Change::Task { path, digest } if task_state(path, digest, None)? != Some(true) => {
            return Err(io::Error::other("La tarea cambió. Volvé a revisarla."));
        }
        _ => {}
    }
    let path = journal_root()?;
    quarantine::initialize_root(&path)?;
    let journal = Journal {
        id: Uuid::new_v4(),
        at: Utc::now(),
        change: change_request.clone(),
    };
    let mut staged = tempfile::NamedTempFile::new_in(&path)?;
    serde_json::to_writer(staged.as_file_mut(), &journal).map_err(io::Error::other)?;
    staged.as_file().sync_all()?;
    staged
        .persist_noclobber(path.join(format!("{}.json", journal.id)))
        .map_err(|error| error.error)?;
    match change_request {
        Change::Registry(patch) => change(&root, patch, &patch.before, &patch.after),
        Change::Task { path, digest } => task_state(path, digest, Some(false)).map(|_| ()),
    }
}

fn read_journal(root: &Path, id: Uuid) -> io::Result<Journal> {
    let file = scan::open_local_file(&root.join(format!("{id}.json")), false)?;
    let journal: Journal =
        serde_json::from_reader(file.take(256 * 1024)).map_err(io::Error::other)?;
    if journal.id != id || !journal.change.valid() {
        return Err(io::Error::other("El respaldo no es válido."));
    }
    Ok(journal)
}

pub fn undo(id: Uuid) -> io::Result<()> {
    let _guard = WRITES
        .lock()
        .map_err(|_| io::Error::other("Otra reparación se interrumpió."))?;
    let journal = read_journal(&journal_root()?, id)?;
    match journal.change {
        Change::Registry(patch) => change(
            &RegKey::predef(HKEY_CURRENT_USER),
            &patch,
            &patch.after,
            &patch.before,
        ),
        Change::Task { path, digest } => task_state(&path, &digest, Some(true)).map(|_| ()),
    }
}

pub fn backups() -> io::Result<Vec<Backup>> {
    let folder = journal_root()?;
    if !folder.try_exists()? {
        return Ok(Vec::new());
    }
    let root = RegKey::predef(HKEY_CURRENT_USER);
    let mut rows = fs::read_dir(&folder)?
        .filter_map(Result::ok)
        .filter_map(|file| Uuid::parse_str(file.path().file_stem()?.to_str()?).ok())
        .filter_map(|id| read_journal(&folder, id).ok())
        .map(|journal| {
            let (can_undo, status) = match &journal.change {
                Change::Registry(patch) => match current(&root, patch) {
                    Ok(value) if value == patch.after => (true, "Aplicada"),
                    Ok(value) if value == patch.before => (false, "Entrada original presente"),
                    _ => (false, "La entrada cambió"),
                },
                Change::Task { path, digest } => match task_state(path, digest, None) {
                    Ok(Some(false)) => (true, "Tarea deshabilitada"),
                    Ok(Some(true)) => (false, "Tarea habilitada"),
                    _ => (false, "La tarea cambió o ya no está disponible"),
                },
            };
            Backup {
                id: journal.id,
                title: journal.change.title(),
                at: journal.at,
                can_undo,
                status,
            }
        })
        .collect::<Vec<_>>();
    rows.sort_by_key(|row| std::cmp::Reverse(row.at));
    Ok(rows)
}

fn remove_row(
    key: &str,
    name: String,
    value: SavedValue,
    title: String,
    detail: String,
) -> OptionRow {
    OptionRow {
        title,
        detail,
        patch: Change::Registry(Patch {
            key: key.into(),
            name,
            before: Some(value),
            after: None,
        }),
    }
}

fn display_value(value: &SavedValue) -> String {
    if let Some(text) = value.text() {
        if text.trim_start().starts_with(['{', '[']) {
            return "Configuración compuesta".into();
        }
        let text = text.split(['?', '#']).next().unwrap_or_default();
        // Hide credentials embedded in URLs or proxy strings.
        return safe_label(text.rsplit('@').next().unwrap_or_default());
    }
    "Configuración numérica".into()
}

pub fn options() -> io::Result<Vec<OptionRow>> {
    let root = RegKey::predef(HKEY_CURRENT_USER);
    let known: HashSet<_> = quarantine::list()?
        .into_iter()
        .filter(|entry| {
            entry.detection.confidence == Confidence::Known
                && signatures::HASHES.contains_key(entry.detection.sha256.as_str())
                && !entry.original_exists()
        })
        .map(|entry| normalized(&entry.detection.path))
        .collect();
    let mut rows = Vec::new();
    if let Ok(key) = root.open_subkey(INTERNET) {
        if key
            .get_value::<u32, _>("ProxyEnable")
            .is_ok_and(|enabled| enabled == 1)
        {
            let detail = key
                .get_raw_value("ProxyServer")
                .ok()
                .and_then(SavedValue::from_raw)
                .map_or_else(
                    || "Proxy activo para este usuario".into(),
                    |value| display_value(&value),
                );
            rows.push(OptionRow {
                title: "Windows · Desactivar proxy manual del usuario".into(),
                detail,
                patch: Change::Registry(Patch {
                    key: INTERNET.into(),
                    name: "ProxyEnable".into(),
                    before: Some(SavedValue::Dword(1u32.to_le_bytes().to_vec())),
                    after: Some(SavedValue::Dword(0u32.to_le_bytes().to_vec())),
                }),
            });
        }
        if let Some(value @ (SavedValue::Text(_) | SavedValue::Expand(_))) = key
            .get_raw_value("AutoConfigURL")
            .ok()
            .and_then(SavedValue::from_raw)
        {
            let detail = display_value(&value);
            rows.push(remove_row(
                INTERNET,
                "AutoConfigURL".into(),
                value,
                "Windows · Quitar configuración automática de proxy".into(),
                detail,
            ));
        }
    }
    if !known.is_empty()
        && let Ok((tasks, _)) = crate::audit::registered_tasks()
    {
        for (path, xml) in tasks {
            if !allowed_task(&path) {
                continue;
            }
            let Some((command, args)) = task_command(&xml) else {
                continue;
            };
            let Some(target) = command_target(&command, &args) else {
                continue;
            };
            if known.contains(&normalized(&target))
                && let Some(digest) = task_digest(&xml)
            {
                rows.push(OptionRow {
                    title: format!("Deshabilitar tarea · {}", safe_label(&path)),
                    detail: safe_label(&format!(
                        "Apunta al archivo ya aislado {}",
                        target.display()
                    )),
                    patch: Change::Task { path, digest },
                });
            }
        }
    }
    for key_name in STARTUP {
        let Ok(key) = root.open_subkey(key_name) else {
            continue;
        };
        for (name, value) in key.enum_values().filter_map(Result::ok) {
            let Some(value) = SavedValue::from_raw(value) else {
                continue;
            };
            let Some(command) = value.text().and_then(|text| startup_target(&text)) else {
                continue;
            };
            if known.contains(&normalized(&command)) {
                rows.push(remove_row(
                    key_name,
                    name.clone(),
                    value,
                    format!("Quitar entrada de inicio · {}", safe_label(&name)),
                    safe_label(&format!(
                        "Apunta al archivo ya aislado {}",
                        command.display()
                    )),
                ));
            }
        }
    }
    let local = native::known_folder(&FOLDERID_LocalAppData)?;
    for (browser, root_key, files) in BROWSERS {
        if let Ok(key) = root.open_subkey(root_key) {
            for &policy in POLICIES {
                if let Some(value) = key
                    .get_raw_value(policy)
                    .ok()
                    .and_then(SavedValue::from_raw)
                {
                    let detail = display_value(&value);
                    rows.push(remove_row(
                        root_key,
                        policy.into(),
                        value,
                        format!("{browser} · Quitar {policy}"),
                        detail,
                    ));
                }
            }
        }
        for list in LISTS {
            let path = format!(r"{root_key}\{list}");
            let Ok(key) = root.open_subkey(&path) else {
                continue;
            };
            for (name, raw) in key
                .enum_values()
                .filter_map(Result::ok)
                .filter(|(name, _)| numbered(name))
                .take(500)
            {
                let Some(value) = SavedValue::from_raw(raw) else {
                    continue;
                };
                let detail = display_value(&value);
                rows.push(remove_row(
                    &path,
                    name,
                    value,
                    format!("{browser} · Quitar entrada de {list}"),
                    detail,
                ));
            }
        }
        let data = normalized(&local.join(files));
        let ids: std::collections::BTreeSet<_> = known
            .iter()
            .filter_map(|path| extension_in_profile(path, &data))
            .collect();
        let path = format!(r"{root_key}\ExtensionInstallBlocklist");
        let items: HashMap<_, _> = root
            .open_subkey(&path)
            .ok()
            .into_iter()
            .flat_map(|key| key.enum_values().filter_map(Result::ok).collect::<Vec<_>>())
            .collect();
        if items
            .values()
            .any(|raw| String::from_reg_value(raw).is_ok_and(|text| text == "*"))
        {
            continue;
        }
        let mut free = (1..=10_000)
            .map(|n| n.to_string())
            .filter(|n| !items.contains_key(n));
        for id in ids {
            if items
                .values()
                .any(|raw| String::from_reg_value(raw).ok().as_deref() == Some(id))
            {
                continue;
            }
            let Some(name) = free.next() else {
                break;
            };
            let value = SavedValue::from_raw(id.to_reg_value()).expect("cadena corta");
            rows.push(OptionRow {
                title: format!("{browser} · Bloquear extensión"),
                detail: format!("{id} · contiene un archivo conocido ya aislado"),
                patch: Change::Registry(Patch {
                    key: path.clone(),
                    name,
                    before: None,
                    after: Some(value),
                }),
            });
        }
    }
    Ok(rows)
}

fn allowed_task(path: &str) -> bool {
    let Some(relative) = path.strip_prefix('\\') else {
        return false;
    };
    path.len() <= 1024
        && !path.contains(['\0', ':', '/'])
        && !relative
            .split('\\')
            .next()
            .is_some_and(|part| part.eq_ignore_ascii_case("Microsoft"))
        && relative
            .split('\\')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

fn task_command(xml: &str) -> Option<(String, String)> {
    let doc = roxmltree::Document::parse(xml).ok()?;
    let actions = doc
        .root_element()
        .children()
        .find(|node| node.has_tag_name("Actions"))?;
    let mut children = actions.children().filter(roxmltree::Node::is_element);
    let action = children.next()?;
    if !action.has_tag_name("Exec") || children.next().is_some() {
        return None;
    }
    let command = action
        .children()
        .find(|node| node.has_tag_name("Command"))?
        .text()?
        .trim();
    let args = action
        .children()
        .find(|node| node.has_tag_name("Arguments"))
        .and_then(|node| node.text())
        .unwrap_or_default();
    (!command.contains('"')).then(|| (command.to_owned(), args.to_owned()))
}

fn task_digest(xml: &str) -> Option<String> {
    let doc = roxmltree::Document::parse(xml).ok()?;
    let enabled = doc
        .root_element()
        .children()
        .find(|node| node.has_tag_name("Settings"))
        .and_then(|node| node.children().find(|node| node.has_tag_name("Enabled")));
    let mut normalized = xml.to_owned();
    if let Some(node) = enabled {
        let range = node.range();
        let start = xml[..range.start].trim_end().len();
        normalized.replace_range(start..range.end, "");
    }
    Some(scan::digest(normalized.as_bytes()))
}

fn task_state(path: &str, digest: &str, set: Option<bool>) -> io::Result<Option<bool>> {
    if !allowed_task(path) {
        return Err(io::Error::other(
            "La tarea está fuera del alcance permitido.",
        ));
    }
    let (folder, name) = path
        .rsplit_once('\\')
        .ok_or_else(|| io::Error::other("Ruta de tarea inválida."))?;
    let result = crate::audit::with_task_service(|service| unsafe {
        let folder =
            service.GetFolder(&BSTR::from(if folder.is_empty() { r"\" } else { folder }))?;
        let task = folder.GetTask(&BSTR::from(name))?;
        if task_digest(&task.Xml()?.to_string()).as_deref() != Some(digest) {
            return Ok(None);
        }
        let enabled = task.Enabled()?.0 != 0;
        if let Some(desired) = set {
            if desired == enabled {
                return Ok(None);
            }
            task.SetEnabled(VARIANT_BOOL(if desired { -1 } else { 0 }))?;
        }
        Ok(Some(enabled))
    })
    .map_err(io::Error::other)?;
    if set.is_some() && result.is_none() {
        return Err(io::Error::other("La tarea cambió. Volvé a revisarla."));
    }
    Ok(result)
}

fn normalized(path: &Path) -> String {
    let text = path.to_string_lossy();
    text.strip_prefix(r"\\?\")
        .unwrap_or(&text)
        .replace('/', "\\")
        .to_ascii_lowercase()
}

fn extension_in_profile<'a>(path: &'a str, profile_base: &str) -> Option<&'a str> {
    let mut suffix = path
        .strip_prefix(profile_base)?
        .strip_prefix('\\')?
        .split('\\');
    suffix.next()?; // Profile directory.
    if suffix.next()? != "extensions" {
        return None;
    }
    let id = suffix.next()?;
    (extension_id(id) && suffix.next().is_some() && suffix.next().is_some()).then_some(id)
}

fn startup_target(command: &str) -> Option<PathBuf> {
    let command = command.trim_start();
    let (executable, args) = if let Some(quoted) = command.strip_prefix('"') {
        let (executable, trailing) = quoted.split_once('"')?;
        if !trailing.is_empty() && !trailing.starts_with(char::is_whitespace) {
            return None;
        }
        (executable, trailing.trim_start())
    } else {
        let end = command.find(char::is_whitespace).unwrap_or(command.len());
        (&command[..end], command[end..].trim_start())
    };
    command_target(executable, args)
}

fn command_target(executable: &str, args: &str) -> Option<PathBuf> {
    script_target(executable, args).or_else(|| local_target(executable))
}

fn script_target(executable: &str, args: &str) -> Option<PathBuf> {
    let host = Path::new(executable)
        .file_name()?
        .to_str()?
        .to_ascii_lowercase();
    let extensions: &[&str] = match host.as_str() {
        "powershell" | "powershell.exe" | "pwsh" | "pwsh.exe" => &["ps1"],
        "wscript" | "wscript.exe" | "cscript" | "cscript.exe" => {
            &["vbs", "vbe", "js", "jse", "wsf"]
        }
        "mshta" | "mshta.exe" => &["hta"],
        _ => return None,
    };
    let args = native::command_arguments(args)?;
    let candidate = if extensions == ["ps1"] {
        let mut args = args.iter().skip_while(|arg| {
            matches!(
                arg.to_ascii_lowercase().as_str(),
                "-noprofile" | "-nologo" | "-noninteractive"
            )
        });
        if !args.next()?.eq_ignore_ascii_case("-file") {
            return None;
        }
        args.next()?
    } else {
        args.iter().find(|arg| {
            !matches!(
                arg.to_ascii_lowercase().as_str(),
                "//nologo" | "//b" | "//i"
            )
        })?
    };
    let path = local_target(candidate)?;
    let extension = path.extension()?.to_str()?;
    extensions
        .iter()
        .any(|expected| extension.eq_ignore_ascii_case(expected))
        .then_some(path)
}

fn local_target(value: &str) -> Option<PathBuf> {
    if value.is_empty() || value.chars().any(char::is_control) {
        return None;
    }
    let input = native::wide(value);
    let mut buffer = [0u16; 4096];
    let result = unsafe {
        ExpandEnvironmentStringsW(input.as_ptr(), buffer.as_mut_ptr(), buffer.len() as u32)
    } as usize;
    if result == 0 || result > buffer.len() {
        return None;
    }
    let expanded = String::from_utf16(&buffer[..result - 1]).ok()?;
    let path = PathBuf::from(expanded);
    if !quarantine::valid_local_path(&path) || !native::on_local_drive(&path) {
        return None;
    }
    // The executable was already isolated. Canonicalize the parent only.
    let parent = fs::canonicalize(path.parent()?).ok()?;
    Some(parent.join(path.file_name()?))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn confines_patches_and_matches_profile_boundaries() {
        let value = SavedValue::from_raw("example.invalid".to_reg_value()).unwrap();
        let Change::Registry(patch) = remove_row(
            BROWSERS[0].1,
            "HomepageLocation".into(),
            value,
            String::new(),
            String::new(),
        )
        .patch
        else {
            panic!("Se esperaba un valor del registro");
        };
        assert!(patch.valid());
        assert!(
            !Patch {
                key: r"SYSTEM\CurrentControlSet\Services".into(),
                ..patch
            }
            .valid()
        );
        let base = r"c:\browser\user data";
        let id = "abcdefghijklmnopabcdefghijklmnop";
        assert_eq!(
            extension_in_profile(&format!(r"{base}\default\extensions\{id}\1\file.js"), base),
            Some(id)
        );
        assert!(
            extension_in_profile(
                &format!(r"{base}-other\default\extensions\{id}\1\file.js"),
                base
            )
            .is_none()
        );
    }

    #[test]
    fn task_identity_allows_only_the_enabled_change() {
        let xml = r"<Task><Settings><Enabled>true</Enabled></Settings><Actions><Exec><Command>C:\example.exe</Command></Exec></Actions></Task>";
        assert_eq!(task_digest(xml), task_digest(&xml.replace("true", "false")));
        assert_ne!(
            task_digest(xml),
            task_digest(&xml.replace("example", "changed"))
        );
        assert!(task_command(&xml.replace("</Actions>", "<ComHandler/></Actions>")).is_none());
        assert!(!allowed_task(r"\Microsoft\Windows\Example"));
    }

    #[test]
    fn correlates_literal_local_script_targets_without_evaluating_arguments() {
        let directory = tempfile::tempdir().unwrap();
        let script = directory.path().join("file with spaces.ps1");
        let args = format!(r#"-NoProfile -File "{}""#, script.display());
        let expected = fs::canonicalize(directory.path())
            .unwrap()
            .join(script.file_name().unwrap());
        assert_eq!(
            startup_target(&format!("powershell.exe {args}")),
            Some(expected.clone())
        );
        assert!(startup_target(&format!("powershell.exe -Command {args}")).is_none());
        assert!(startup_target("mshta.exe https://example.invalid/test.hta").is_none());
        assert!(startup_target("wscript.exe relative.vbs").is_none());
        let xml = format!(
            "<Task><Actions><Exec><Command>powershell.exe</Command><Arguments>{args}</Arguments></Exec></Actions></Task>"
        );
        let (command, args) = task_command(&xml).unwrap();
        assert_eq!(command_target(&command, &args), Some(expected));
    }

    #[test]
    fn registry_change_round_trips_an_isolated_fixture() {
        let root = RegKey::predef(HKEY_CURRENT_USER);
        let path = format!(r"Software\LapiDefender-test-{}", Uuid::new_v4());
        let (key, _) = root.create_subkey(&path).unwrap();
        let outcome = (|| -> io::Result<()> {
            key.set_value("fixture", &"original")?;
            let original = Some(SavedValue::from_raw(key.get_raw_value("fixture")?).unwrap());
            let patch = Patch {
                key: path.clone(),
                name: "fixture".into(),
                before: original,
                after: None,
            };
            change(&root, &patch, &patch.before, &patch.after)?;
            assert!(current(&root, &patch)?.is_none());
            change(&root, &patch, &patch.after, &patch.before)?;
            assert_eq!(key.get_value::<String, _>("fixture")?, "original");
            Ok(())
        })();
        drop(key);
        root.delete_subkey(path).unwrap();
        outcome.unwrap();
    }

    #[test]
    fn preserves_values_changed_since_the_snapshot() {
        let sample = std::env::temp_dir().join("known-file.exe");
        let command = format!(r#""{}" --test"#, sample.display());
        assert_eq!(
            normalized(&startup_target(&command).unwrap()),
            normalized(
                &fs::canonicalize(sample.parent().unwrap())
                    .unwrap()
                    .join("known-file.exe")
            )
        );
        assert!(startup_target("relative.exe --argument").is_none());
        let patch = Patch {
            key: STARTUP[0].into(),
            name: Uuid::new_v4().to_string(),
            before: SavedValue::from_raw("missing".to_reg_value()),
            after: None,
        };
        let root = RegKey::predef(HKEY_CURRENT_USER);
        assert!(change(&root, &patch, &patch.before, &None).is_err());
    }
}
