use std::{fs, path::Path};

include!("src/icon_grid.rs");

/// Escribe un .ico con varias resoluciones (PNG sin compresión no hace falta: BMP de 32 bits).
fn write_ico(path: &Path) {
    let sizes = [1usize, 2, 3, 4, 16]; // 16, 32, 48, 64 y 256 px
    let images: Vec<(u32, Vec<u8>)> = sizes
        .iter()
        .map(|&scale| {
            let (rgba, size) = icon_rgba(scale);
            let s = size as usize;
            let and_row = s.div_ceil(32) * 4;
            let mut dib = Vec::new();
            dib.extend_from_slice(&40u32.to_le_bytes());
            dib.extend_from_slice(&(s as i32).to_le_bytes());
            dib.extend_from_slice(&((s * 2) as i32).to_le_bytes());
            dib.extend_from_slice(&1u16.to_le_bytes());
            dib.extend_from_slice(&32u16.to_le_bytes());
            dib.extend_from_slice(&[0u8; 24]);
            for y in (0..s).rev() {
                for x in 0..s {
                    let i = (y * s + x) * 4;
                    dib.extend_from_slice(&[rgba[i + 2], rgba[i + 1], rgba[i], rgba[i + 3]]);
                }
            }
            dib.resize(dib.len() + and_row * s, 0);
            (size, dib)
        })
        .collect();
    let mut ico = Vec::new();
    ico.extend_from_slice(&[0, 0, 1, 0]);
    ico.extend_from_slice(&(images.len() as u16).to_le_bytes());
    let mut offset = 6 + 16 * images.len() as u32;
    for (size, dib) in &images {
        let dim = if *size >= 256 { 0 } else { *size as u8 };
        ico.extend_from_slice(&[dim, dim, 0, 0]);
        ico.extend_from_slice(&1u16.to_le_bytes());
        ico.extend_from_slice(&32u16.to_le_bytes());
        ico.extend_from_slice(&(dib.len() as u32).to_le_bytes());
        ico.extend_from_slice(&offset.to_le_bytes());
        offset += dib.len() as u32;
    }
    for (_, dib) in &images {
        ico.extend_from_slice(dib);
    }
    fs::write(path, ico).expect("escribir ícono");
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src/icon_grid.rs");
    write_ico(Path::new("ui/icon.ico"));
    let mut res = winres::WindowsResource::new();
    res.set_icon("ui/icon.ico");
    res.set("ProductName", "LapiDefender");
    res.set("FileDescription", "LapiDefender - Limpieza de malware y ClickFix");
    res.compile().expect("recursos de Windows");
}
