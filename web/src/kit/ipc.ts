// Puente con Rust: { id, cmd, payload } de ida y { id, ok, data, error } de vuelta.
type Reply = { id: number; ok: boolean; data: unknown; error?: string | null };
const pending = new Map<number, { resolve: (v: never) => void; reject: (e: Error) => void }>();
let nextId = 1;

export function receive(reply: Reply) {
  const entry = pending.get(reply.id);
  if (!entry) return;
  pending.delete(reply.id);
  if (reply.ok) entry.resolve(reply.data as never);
  else entry.reject(new Error(reply.error || "Error"));
}

export function invoke<T = unknown>(cmd: string, payload?: unknown): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    if (!window.ipc) return reject(new Error("La interfaz no está conectada con el programa."));
    const id = nextId++;
    pending.set(id, { resolve: resolve as (v: never) => void, reject });
    window.ipc.postMessage(JSON.stringify(payload === undefined ? { id, cmd } : { id, cmd, payload }));
  });
}
