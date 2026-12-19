// Copies the bundled CyberWarden CLI and current Node.js runtime into Tauri resources before packaging.
import { copyFileSync, existsSync, mkdirSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

// Locate desktop/ and repo root folders reliably on any OS.
const here = dirname(fileURLToPath(import.meta.url));
const desktopDir = resolve(here, "..");
const repoRoot = resolve(desktopDir, "..");

// Source self-contained CLI bundle built by root `npm run build`.
const cliSource = resolve(repoRoot, "dist", "cli.cjs");
// Destination resources folder bundled inside the Tauri installer.
const resourcesDir = resolve(desktopDir, "src-tauri", "resources");

// Fail clearly if the root CLI bundle has not been built yet.
if (!existsSync(cliSource)) {
  console.error(`Missing ${cliSource}. Run "npm run build" in the repository root first.`);
  process.exit(1);
}

// Ensure the resources folder exists.
mkdirSync(resourcesDir, { recursive: true });

// Copy the self-contained CLI bundle.
copyFileSync(cliSource, resolve(resourcesDir, "cli.cjs"));

// Copy the Node runtime binary so end users do not need Node.js installed.
const nodeName = process.platform === "win32" ? "node.exe" : "node";
copyFileSync(process.execPath, resolve(resourcesDir, nodeName));

console.log(`Staged CyberWarden engine into ${resourcesDir}`);
