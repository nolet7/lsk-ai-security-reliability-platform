import { createRoot } from "react-dom/client";
import { App } from "./app";
import { signIn } from "./auth";
import "./style.css";

const root = createRoot(document.getElementById("root")!);
root.render(<main className="message"><p>Signing in…</p></main>);
signIn()
  .then(() => root.render(<App />))
  .catch((cause: unknown) => root.render(<main className="message"><p className="error" role="alert">Sign-in failed: {cause instanceof Error ? cause.message : "unknown error"}</p></main>));
