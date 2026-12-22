// Dibujos de píxel: títulos en mapa de bits de 5×7, íconos de 8×8 y el escudo de 16×16.
const GLYPHS: Record<string, number[]> = {
  A: [14, 17, 17, 31, 17, 17, 17], B: [30, 17, 17, 30, 17, 17, 30], C: [14, 17, 16, 16, 16, 17, 14],
  D: [30, 17, 17, 17, 17, 17, 30], E: [31, 16, 16, 30, 16, 16, 31], F: [31, 16, 16, 30, 16, 16, 16],
  G: [14, 17, 16, 23, 17, 17, 15], H: [17, 17, 17, 31, 17, 17, 17], I: [14, 4, 4, 4, 4, 4, 14],
  J: [7, 2, 2, 2, 2, 18, 12], K: [17, 18, 20, 24, 20, 18, 17], L: [16, 16, 16, 16, 16, 16, 31],
  M: [17, 27, 21, 21, 17, 17, 17], N: [17, 17, 25, 21, 19, 17, 17], O: [14, 17, 17, 17, 17, 17, 14],
  P: [30, 17, 17, 30, 16, 16, 16], Q: [14, 17, 17, 17, 21, 18, 13], R: [30, 17, 17, 30, 20, 18, 17],
  S: [15, 16, 16, 14, 1, 1, 30], T: [31, 4, 4, 4, 4, 4, 4], U: [17, 17, 17, 17, 17, 17, 14],
  V: [17, 17, 17, 17, 17, 10, 4], W: [17, 17, 17, 21, 21, 21, 10], X: [17, 17, 10, 4, 10, 17, 17],
  Y: [17, 17, 10, 4, 4, 4, 4], Z: [31, 1, 2, 4, 8, 16, 31], "Ñ": [14, 0, 17, 25, 21, 19, 17],
  0: [14, 17, 19, 21, 25, 17, 14], 1: [4, 12, 4, 4, 4, 4, 14], 2: [14, 17, 1, 2, 4, 8, 31],
  3: [31, 2, 4, 2, 1, 17, 14], 4: [2, 6, 10, 18, 31, 2, 2], 5: [31, 16, 30, 1, 1, 17, 14],
  6: [6, 8, 16, 30, 17, 17, 14], 7: [31, 1, 2, 4, 8, 8, 8], 8: [14, 17, 17, 14, 17, 17, 14],
  9: [14, 17, 17, 15, 1, 2, 12], " ": [0, 0, 0, 0, 0, 0, 0], "!": [4, 4, 4, 4, 4, 0, 4],
  "?": [14, 17, 1, 2, 4, 0, 4], ".": [0, 0, 0, 0, 0, 12, 12], ",": [0, 0, 0, 0, 12, 4, 8],
  ":": [0, 12, 12, 0, 12, 12, 0], "-": [0, 0, 0, 31, 0, 0, 0], "+": [0, 4, 4, 31, 4, 4, 0],
  "/": [1, 1, 2, 4, 8, 16, 16], "(": [2, 4, 8, 8, 8, 4, 2], ")": [8, 4, 2, 2, 2, 4, 8],
  "%": [24, 25, 2, 4, 8, 19, 3], "¿": [4, 0, 4, 8, 16, 17, 14], "¡": [4, 0, 4, 4, 4, 4, 4],
};
const PLAIN: Record<string, string> = { "Á": "A", "É": "E", "Í": "I", "Ó": "O", "Ú": "U", "Ü": "U" };

export function Px({ text, size = 3, color = "currentColor", className }: { text: string; size?: number; color?: string; className?: string }) {
  const chars = [...text.toUpperCase()].map(c => PLAIN[c] ?? c);
  const width = chars.length * 6;
  let d = "";
  chars.forEach((c, i) => (GLYPHS[c] ?? GLYPHS["?"]).forEach((row, y) => { for (let x = 0; x < 5; x++) if (row & (16 >> x)) d += `M${i * 6 + x} ${y}h1v1h-1z`; }));
  return (
    <svg width={width * size} height={8 * size} viewBox={`0 0 ${width} 8`} role="img" aria-label={text} className={className} style={{ maxWidth: "100%" }}>
      <path d={d} fill="rgb(0 0 0 / 55%)" transform="translate(1 1)" /><path d={d} fill={color} />
    </svg>
  );
}

const ICON_GRID = [
  "......kkkk......", "...kkkCCCCkkk...", ".kkCCCCCCCCCCkk.", ".kCCvvvvvvvvCCk.",
  ".kCvllvvvvvvvCk.", ".kCvlvvvvvvvvCk.", ".kCvvvvvvvvGgCk.", ".kCvvvvvvvGGvCk.",
  ".kCvGgvvvGGvvCk.", ".kCvvGGvGGvvvCk.", "..kCvvGGGvvvCk..", "..kCvvvGvvvvCk..",
  "...kCvvvvvvCk...", "....kCvvvvCk....", ".....kCCCCk.....", "......kkkk......",
];
const CALM: Record<string, string> = { k: "#0e0a20", C: "#5eead4", v: "#6d28d9", l: "#c4b5fd", G: "#4ade80", g: "#16a34a" };
const ALERT: Record<string, string> = { ...CALM, v: "#9f1239", l: "#fda4af", G: "#fbbf24", g: "#b45309" };
export const Shield = ({ alert, className }: { alert?: boolean; className?: string }) => (
  <svg viewBox="0 0 16 16" className={className} aria-hidden>
    {ICON_GRID.flatMap((row, y) => [...row].map((c, x) => CALM[c] && <rect key={`${x}-${y}`} x={x} y={y} width="1" height="1" fill={(alert ? ALERT : CALM)[c]} />))}
  </svg>
);

const ICONS = {
  home: ["...##...", "..####..", ".######.", "########", ".#....#.", ".#.##.#.", ".#.##.#.", ".######."],
  list: ["########", "#......#", "#.##.#.#", "#......#", "#.###..#", "#......#", "#.##.#.#", "########"],
  prompt: ["########", "#......#", "#.#....#", "#..#...#", "#.#.##.#", "#......#", "########", "........"],
  box: ["........", "########", "#.####.#", "########", "#......#", "#..##..#", "#......#", "########"],
  alert: ["...##...", "...##...", "..#..#..", "..#..#..", ".#.##.#.", ".#....#.", "#..##..#", "########"],
  info: ["..####..", ".#....#.", "#..##..#", "#......#", "#..##..#", "#..##..#", ".#....#.", "..####.."],
  bolt: ["....###.", "...###..", "..###...", ".######.", "....##..", "...##...", "..##....", ".#......"],
  disk: ["########", "#......#", "#.####.#", "#.#..#.#", "#.####.#", "#......#", "#....#.#", "########"],
  wrench: ["......##", ".....#.#", "....#..#", "...#.##.", "..#.#...", ".#.#....", "#.#.....", "##......"],
  rescue: ["..####..", ".#.##.#.", "#..##..#", "########", "########", "#..##..#", ".#.##.#.", "..####.."],
  camera: ["........", "..###...", "########", "#..##..#", "#.#..#.#", "#.#..#.#", "#..##..#", "########"],
  folder: ["........", "###.....", "#..####.", "########", "#......#", "#......#", "#......#", "########"],
};
export type IconName = keyof typeof ICONS;
const ICON_TINT: Record<IconName, string> = { wrench: "#5eead4", rescue: "#fb7185", home: "#5eead4", list: "#c4b5fd", prompt: "#fbbf24", box: "#4ade80", alert: "#fbbf24", info: "#a29cd0", bolt: "#4ade80", disk: "#5eead4", folder: "#c4b5fd", camera: "#fbbf24" };
export const Icon = ({ name, className }: { name: IconName; className?: string }) => (
  <svg viewBox="0 0 8 8" fill={ICON_TINT[name]} className={className} aria-hidden>
    <path d={ICONS[name].flatMap((row, y) => [...row].map((c, x) => (c === "#" ? `M${x} ${y}h1v1h-1z` : ""))).join("")} />
  </svg>
);
