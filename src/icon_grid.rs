// Ícono pixel art de LapiDefender (16×16). Lo usan build.rs (archivo .ico) y la ventana.
pub const ICON_GRID: [&str; 16] = [
    "......kkkk......",
    "...kkkCCCCkkk...",
    ".kkCCCCCCCCCCkk.",
    ".kCCvvvvvvvvCCk.",
    ".kCvllvvvvvvvCk.",
    ".kCvlvvvvvvvvCk.",
    ".kCvvvvvvvvGgCk.",
    ".kCvvvvvvvGGvCk.",
    ".kCvGgvvvGGvvCk.",
    ".kCvvGGvGGvvvCk.",
    "..kCvvGGGvvvCk..",
    "..kCvvvGvvvvCk..",
    "...kCvvvvvvCk...",
    "....kCvvvvCk....",
    ".....kCCCCk.....",
    "......kkkk......",
];

pub fn icon_color(ch: u8) -> [u8; 4] {
    match ch {
        b'k' => [14, 10, 32, 255],
        b'C' => [94, 234, 212, 255],
        b'v' => [109, 40, 217, 255],
        b'l' => [196, 181, 253, 255],
        b'G' => [74, 222, 128, 255],
        b'g' => [22, 163, 74, 255],
        _ => [0, 0, 0, 0],
    }
}

/// Imagen RGBA del ícono, ampliada sin suavizado (`scale` píxeles por celda).
pub fn icon_rgba(scale: usize) -> (Vec<u8>, u32) {
    let size = 16 * scale;
    let mut out = Vec::with_capacity(size * size * 4);
    for y in 0..size {
        let row = ICON_GRID[y / scale].as_bytes();
        for x in 0..size {
            out.extend_from_slice(&icon_color(row[x / scale]));
        }
    }
    (out, size as u32)
}
