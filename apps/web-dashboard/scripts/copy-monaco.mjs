import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const appRoot = path.resolve(__dirname, "..");

const monacoPkgPath = require.resolve("monaco-editor/package.json");
const sourceVsDir = path.join(path.dirname(monacoPkgPath), "min", "vs");
const targetVsDir = path.join(appRoot, "public", "vs");

if (!fs.existsSync(sourceVsDir)) {
  throw new Error(`Direktori aset Monaco tidak ditemukan di: ${sourceVsDir}`);
}

fs.rmSync(targetVsDir, { recursive: true, force: true });
fs.mkdirSync(path.dirname(targetVsDir), { recursive: true });
fs.cpSync(sourceVsDir, targetVsDir, { recursive: true, force: true });
console.log(`Monaco assets disinkronkan ke ${path.relative(appRoot, targetVsDir)}`);
