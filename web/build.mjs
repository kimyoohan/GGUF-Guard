import { readFile, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

const source = (name) => new URL(name, import.meta.url);
const target = process.env.CARGO_TARGET_DIR || fileURLToPath(source("../target/"));
const [template, worker, wasm, license] = await Promise.all([
  readFile(source("app.html"), "utf8"),
  readFile(source("worker.js"), "utf8"),
  readFile(resolve(target, "wasm32-unknown-unknown", "release", "gguf_guard.wasm")),
  readFile(source("../LICENSE"), "utf8")
]);
for (const marker of ["__LICENSE_TEXT__", "__WORKER_JS__", "__WASM_B64__"]) {
  if (template.split(marker).length !== 2) throw new Error("Missing or duplicate marker " + marker);
}
if (/<\/script[\s>]/i.test(worker)) throw new Error("Worker source contains a closing script element");
const html = template
  .replace("__LICENSE_TEXT__", () => license.trimEnd())
  .replace("__WORKER_JS__", () => worker)
  .replace("__WASM_B64__", () => wasm.toString("base64"));
const output = process.argv[2] || fileURLToPath(source("../GGUF-Guard.html"));
await writeFile(output, html);
