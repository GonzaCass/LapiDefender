use std::{
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::LazyLock,
    time::Duration,
};

use boreal::{Compiler, MetadataValue, Scanner, compiler::CompilerParams, scanner::ScanParams};

use crate::{audit, native, quarantine, scan, signatures};

const BUNDLED_SOURCE: &str = include_str!("../assets/signatures/rules/lapidefender.yar");
pub const NOTICE: &str = include_str!("../assets/LICENSE-BOREAL.txt");
const MAX_SOURCE: u64 = 512 * 1024;
const MAX_RULES: usize = 512;
const MAX_LABELS: usize = 12;

pub struct Rules(Scanner);

static BUNDLED: LazyLock<Rules> =
    LazyLock::new(|| Rules::compile(BUNDLED_SOURCE).expect("reglas incluidas válidas"));

fn local_path() -> io::Result<PathBuf> {
    Ok(signatures::import_folder()?.join("local.yar"))
}

impl Rules {
    fn compile(source: &str) -> io::Result<Self> {
        let mut compiler = Compiler::new();
        compiler.set_params(
            CompilerParams::default()
                .disable_includes(true)
                .max_strings_per_rule(128),
        );
        compiler
            .add_rules_str(source.trim_start_matches('\u{feff}'))
            .map_err(io::Error::other)?;
        let mut scanner = compiler.finalize();
        scanner.set_scan_params(
            ScanParams::default()
                .match_max_length(0)
                .timeout_duration(Some(Duration::from_millis(300))),
        );
        match scanner.rules().count() {
            0 => return Err(io::Error::other("El archivo no contiene reglas YARA.")),
            count if count > MAX_RULES => {
                return Err(io::Error::other(format!(
                    "El archivo supera las {MAX_RULES} reglas YARA."
                )));
            }
            _ => {}
        }
        Ok(Self(scanner))
    }

    pub fn count(&self) -> usize {
        self.0.rules().count()
    }

    fn append_matches(&self, bytes: &[u8], source: &str, labels: &mut Vec<String>) -> bool {
        let (result, complete) = match self.0.scan_mem(bytes) {
            Ok(result) => (result, true),
            Err((_, partial)) => (partial, false),
        };
        for rule in result.rules.iter().take(MAX_LABELS) {
            let description = rule.metadatas.iter().find_map(|meta| {
                match (self.0.get_string_symbol(meta.name), meta.value) {
                    ("description", MetadataValue::Bytes(text)) => {
                        std::str::from_utf8(self.0.get_bytes_symbol(text)).ok()
                    }
                    _ => None,
                }
            });
            let label = description.unwrap_or(rule.name);
            labels.push(audit::safe_label(&format!("{source} · {label}")));
        }
        complete
    }
}

pub fn bundled_count() -> usize {
    BUNDLED.count()
}

fn read_source(path: &Path) -> io::Result<String> {
    let file = scan::open_local_file(path, false)?;
    let mut source = String::new();
    file.take(MAX_SOURCE + 1).read_to_string(&mut source)?;
    if source.len() as u64 > MAX_SOURCE {
        return Err(io::Error::other("El archivo YARA supera 512 KiB."));
    }
    Ok(source)
}

pub fn local() -> io::Result<Option<Rules>> {
    match read_source(&local_path()?) {
        Ok(source) => Rules::compile(&source).map(Some),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

pub fn import(path: &Path) -> io::Result<usize> {
    if !native::on_local_drive(path) {
        return Err(io::Error::other("Elegí un archivo en una unidad local."));
    }
    let source = read_source(path)?;
    let count = Rules::compile(&source)?.count();
    let destination = local_path()?;
    let folder = destination.parent().expect("ruta del almacén");
    quarantine::initialize_root(folder)?;
    let mut staging = tempfile::NamedTempFile::new_in(folder)?;
    staging.write_all(source.as_bytes())?;
    staging.as_file().sync_all()?;
    staging.persist(destination).map_err(|error| error.error)?;
    Ok(count)
}

pub fn clear() -> io::Result<()> {
    let path = local_path()?;
    let root = path.parent().expect("ruta del almacén");
    if !root.try_exists()? {
        return Ok(());
    }
    quarantine::initialize_root(root)?;
    match std::fs::remove_file(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

pub fn matches(bytes: &[u8], local: Option<&Rules>) -> (Vec<String>, bool) {
    let mut labels = Vec::new();
    let bundled_complete = BUNDLED.append_matches(bytes, "YARA incluida", &mut labels);
    let local_complete =
        local.is_none_or(|rules| rules.append_matches(bytes, "YARA local", &mut labels));
    (labels, bundled_complete && local_complete)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiles_local_rules_without_loading_includes() {
        let source = r#"rule LocalFixture { strings: $s = "fixture-lapi-yara" condition: $s }"#;
        let rules = Rules::compile(source).unwrap();
        let (labels, complete) = matches(b"fixture-lapi-yara", Some(&rules));
        assert!(complete);
        assert_eq!(labels, ["YARA local · LocalFixture"]);
        assert!(matches(b"ordinary text", Some(&rules)).0.is_empty());
        assert!(Rules::compile(r#"include "other.yar""#).is_err());
        assert!(Rules::compile("rule invalid {").is_err());
    }
}
