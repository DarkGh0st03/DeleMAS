// Measures how long the ORIGINAL script keeps the process alive after writing.
import { spawn } from "node:child_process";
const t0 = performance.now(); let tOut;
const c = spawn(process.execPath, ["resolve-did-json.mjs"], { env: process.env });
c.stdout.on("data", () => { tOut ??= performance.now(); });
c.on("exit", () => console.log(JSON.stringify({ to_stdout_ms: +(tOut - t0).toFixed(1), to_exit_ms: +(performance.now() - t0).toFixed(1) })));
