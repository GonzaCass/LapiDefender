import { useEffect, useRef, useState, type ButtonHTMLAttributes, type HTMLAttributes, type ReactNode } from "react";
import { cn, errText } from "./kit/lib";
import { Px } from "./pixel";

const KEYS = { main: "bg-violet text-white", ghost: "bg-raised text-ink", danger: "bg-danger text-white", good: "bg-good text-white" };
export type Kind = keyof typeof KEYS;
export const Btn = ({ kind = "main", small, className, ...props }: ButtonHTMLAttributes<HTMLButtonElement> & { kind?: Kind; small?: boolean }) => (
  <button type="button" className={cn("m-[3px] inline-flex shrink-0 items-center justify-center gap-2 px-4 py-2 text-[13px] font-bold tracking-wide uppercase px-key hover:brightness-112 disabled:brightness-70 disabled:grayscale-80", small && "px-2.5 py-1 text-[11px]", KEYS[kind], className)} {...props} />
);
export const Box = ({ warn, className, ...props }: HTMLAttributes<HTMLDivElement> & { warn?: boolean }) => (
  <div className={cn("relative m-[3px] bg-panel px-4.5 py-4 px-edge", warn && "[--edge:var(--color-amber)]", className)} {...props} />
);
const TONES = { green: "bg-green text-bg", red: "bg-red text-bg", amber: "bg-amber text-bg", violet: "bg-violet text-white", gray: "bg-raised text-muted" };
export type Tone = keyof typeof TONES;
export const Tag = ({ tone, children }: { tone: Tone; children: ReactNode }) => <span className={cn("inline-block shrink-0 px-1.5 text-[10.5px] leading-4.5 font-bold uppercase", TONES[tone])}>{children}</span>;
export const Muted = ({ className, ...props }: HTMLAttributes<HTMLParagraphElement>) => <p className={cn("text-[12px] text-muted", className)} {...props} />;
export const Title = ({ children }: { children: string }) => <h1 className="mb-4"><Px text={children} /></h1>;
export const Row = ({ label, children }: { label: string; children: ReactNode }) => <div className="flex justify-between gap-4 border-b-2 border-dashed border-line px-1 py-2"><span>{label}</span><b className="text-right" aria-live="polite">{children}</b></div>;
export const Toggle = ({ title, detail, checked, onChange }: { title: string; detail: string; checked: boolean; onChange: (v: boolean) => void }) => (
  <label className="flex items-center justify-between gap-4 border-b-2 border-dashed border-line px-1 py-2"><span>{title}<small className="mt-0.5 block text-[11.5px] text-muted">{detail}</small></span><input type="checkbox" checked={checked} onChange={e => onChange(e.target.checked)} /></label>
);
export const Bar = () => <div className="h-5.5 bg-bg p-[3px] inset-shadow-[0_0_0_2px_var(--color-line)]"><div className="h-full w-[30%] animate-crawl px-bar" /></div>;
export const Loading = ({ children }: { children: ReactNode }) => <Box className="flex items-center gap-3 text-muted"><i className="size-3 animate-blink bg-cyan" />{children}</Box>;
export const Empty = ({ children }: { children: ReactNode }) => <Box className="grid justify-items-center gap-3 py-6.5 text-center text-muted">{children}</Box>;

// ---------------------------------------------------------------- Avisos y confirmaciones
type Ask = { title: string; body: ReactNode; ok: string; kind?: Kind; cancel?: string };
type Toast = { id: number; text: string; bad: boolean };
let push: (text: string, bad?: boolean) => void = () => {};
let open: (ask: Ask) => Promise<boolean> = async () => false;
export const toast = (text: string, bad = false) => push(text, bad);
export const fail = (e: unknown) => push(errText(e), true);
export const confirm = (ask: Ask) => open(ask);

export function Feedback() {
  const [toasts, setToasts] = useState<Toast[]>([]);
  const [ask, setAsk] = useState<(Ask & { done: (v: boolean) => void }) | null>(null);
  const dialog = useRef<HTMLDialogElement>(null);
  const next = useRef(1);
  push = (text, bad = false) => {
    const id = next.current++;
    setToasts(t => [...t, { id, text, bad }]);
    setTimeout(() => setToasts(t => t.filter(x => x.id !== id)), 4200);
  };
  open = a => new Promise(done => setAsk(prev => { prev?.done(false); return { ...a, done }; }));
  useEffect(() => { if (ask) dialog.current?.showModal(); else dialog.current?.close(); }, [ask]);
  const close = (v: boolean) => { ask?.done(v); setAsk(null); };
  return (
    <>
      <dialog ref={dialog} onCancel={e => { e.preventDefault(); close(false); }} className="w-[min(640px,calc(100%-60px))] bg-transparent p-0 text-ink">
        {ask && (
          <Box className="flex max-h-[80vh] flex-col gap-3.5 px-5.5 py-5">
            <Px text={ask.title} />
            <div className="min-h-0 space-y-2.5 overflow-y-auto">{ask.body}</div>
            <div className="flex flex-wrap justify-end gap-2.5"><Btn kind="ghost" onClick={() => close(false)}>{ask.cancel ?? "Cancelar"}</Btn><Btn kind={ask.kind ?? "danger"} onClick={() => close(true)}>{ask.ok}</Btn></div>
          </Box>
        )}
      </dialog>
      <div className="fixed right-4.5 bottom-4.5 z-50 grid gap-2" role="status">
        {toasts.map(t => <div key={t.id} className={cn("max-w-95 animate-blip border-l-4 bg-raised px-3.5 py-2.5 break-words", t.bad ? "border-red" : "border-green")}>{t.text}</div>)}
      </div>
    </>
  );
}
