import { createRoot } from "react-dom/client";
import { App } from "./App";
import { receive } from "./kit/ipc";
import "./app.css";

// Nombres que usa src/gui.rs para hablarle a la interfaz.
Object.assign(window, { __reply: receive, __winState: (maximized: boolean) => window.__lapiWin?.(maximized) });
createRoot(document.getElementById("root")!).render(<App />);
