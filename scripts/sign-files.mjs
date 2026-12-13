// Signs one release of bleh in this releases repo. Runs in the "publish" job of
// .github/workflows/publish.yml, after the unsigned files were built in the "build" job.
//
//   node scripts/sign-files.mjs <folder> <manifest SHA-256> <module list SHA-256>
//
// The folder must hold exactly: bleh-update.json, one bleh-Setup-<version>.exe,
// modules.json and the zips it lists. Before anything is signed, every file is checked
// against the manifest and the module list (name, size, SHA-256), and any other file
// stops it. Then it writes bleh-update.json.sig and modules.json.sig (base64 Ed25519
// signature over the file's exact bytes, then a newline), checks both with the public
// half of the key, and prints the version and the public key (not secret).
//
// The private key comes ONLY from the UPDATE_SIGNING_KEY environment variable (PEM
// PKCS#8). It is never printed, never written to a file and never put in an error.
// A missing key is a failure here, not a quiet skip.
//
// Node built-ins only: this file runs on its own, with nothing installed.
import { isUtf8 } from "node:buffer";
import { createHash, createPrivateKey, createPublicKey, sign, verify } from "node:crypto";
import { lstat, readdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const KEY_ENV = "UPDATE_SIGNING_KEY";
const MANIFEST = "bleh-update.json";
const MODULE_LIST = "modules.json";
const SETUP = /^bleh-Setup-(\d{1,6}\.\d{1,6}\.\d{1,6})\.exe$/;
const ZIP = /^[a-z0-9][a-z0-9-]*-\d{1,6}\.\d{1,6}\.\d{1,6}\.zip$/;
const SHA256_HEX = /^[0-9a-f]{64}$/;

// Our own fixed words. Nothing else is ever printed on a failure.
class Stop extends Error {}

function sha256(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

function plainObject(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

// Keep these checks in step with the two app readers. The signing job runs on its own.
const MAX_MANIFEST_CHARS = 4096;
const MAX_LIST_CHARS = 16 * 1024;
const EXE_NAME = /^[A-Za-z0-9][A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]+)*\.exe$/;
const ZIP_NAME = /^[A-Za-z0-9][A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]+)*\.zip$/;

function readJson(text, limit) {
  if (typeof text !== "string" || !text.length || text.length > limit) return null;
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

function exactKeys(value, keys) {
  return plainObject(value) && Object.keys(value).length === keys.length && keys.every((k) => Object.hasOwn(value, k));
}

function versionOk(value) {
  return typeof value === "string" && value.length <= 20 && /^\d{1,6}\.\d{1,6}\.\d{1,6}$/.test(value);
}

function hashOk(value) {
  return typeof value === "string" && SHA256_HEX.test(value);
}

function fileOk(entry, pattern, limit) {
  const { file, size, sha256 } = entry;
  return typeof file === "string" && file.length <= 100 && pattern.test(file) && !file.includes("..") &&
    Number.isInteger(size) && size >= 1 && size <= limit && hashOk(sha256);
}

function readManifest(text) {
  const data = readJson(text, MAX_MANIFEST_CHARS);
  if (!exactKeys(data, ["format", "version", "file", "size", "sha256"])) return null;
  if (data.format !== 1 || !versionOk(data.version) || !fileOk(data, EXE_NAME, 500 * 1024 * 1024)) return null;
  return data;
}

function textOk(value, max) {
  return typeof value === "string" && value.length > 0 && value.length <= max &&
    value.trim() === value && /^[^\u0000-\u001f\u007f<>]+$/.test(value);
}

function entryOk(entry) {
  if (!exactKeys(entry, ["id", "name", "line", "version", "minAppVersion", "file", "size", "sha256", "comingSoon"])) return false;
  if (typeof entry.id !== "string" || !/^[a-z][a-z0-9-]{1,39}$/.test(entry.id)) return false;
  if (!textOk(entry.name, 40) || !textOk(entry.line, 160)) return false;
  if (!versionOk(entry.version) || !versionOk(entry.minAppVersion) || typeof entry.comingSoon !== "boolean") return false;
  if (entry.comingSoon) return entry.file === "" && entry.size === 0 && entry.sha256 === "";
  return fileOk(entry, ZIP_NAME, 300 * 1024 * 1024);
}

function readList(text) {
  const data = readJson(text, MAX_LIST_CHARS);
  if (!exactKeys(data, ["format", "modules"]) || data.format !== 1) return null;
  if (!Array.isArray(data.modules) || data.modules.length > 40) return null;
  const ids = new Set();
  const files = new Set();
  for (const entry of data.modules) {
    if (!entryOk(entry) || ids.has(entry.id) || files.has(entry.file)) return null;
    ids.add(entry.id);
    if (!entry.comingSoon) files.add(entry.file);
  }
  return data;
}

export function manifestTextOk(text) {
  return readManifest(text) !== null;
}

export function listTextOk(text) {
  return readList(text) !== null;
}

function sameFile(entry, bytes) {
  return entry.size === bytes.length && entry.sha256 === sha256(bytes);
}

// Checks the folder and returns what to sign. Throws Stop with fixed words.
async function checkFolder(folder, expected) {
  let names;
  try {
    if (!(await lstat(folder)).isDirectory()) throw new Stop("The folder could not be read.");
    names = (await readdir(folder)).sort();
  } catch {
    throw new Stop("The folder could not be read.");
  }
  for (const name of names) {
    let info;
    try {
      info = await lstat(path.join(folder, name));
    } catch {
      throw new Stop("A file in the folder could not be read.");
    }
    if (!info.isFile() || info.nlink > 1) throw new Stop("The folder holds something that is not a plain file.");
  }
  if (!names.includes(MANIFEST)) throw new Stop("The folder has no bleh-update.json.");
  if (!names.includes(MODULE_LIST)) throw new Stop("The folder has no modules.json.");
  const setups = names.filter((n) => SETUP.test(n));
  if (setups.length !== 1) throw new Stop("The folder must hold exactly one bleh Setup exe.");
  const setupName = setups[0];
  const version = SETUP.exec(setupName)[1];

  const manifestBytes = await readFile(path.join(folder, MANIFEST));
  const listBytes = await readFile(path.join(folder, MODULE_LIST));
  if (sha256(manifestBytes) !== expected.manifest || sha256(listBytes) !== expected.list) {
    throw new Stop("The files are not the ones the build showed.");
  }
  // The app checks the byte count when it verifies a signature, then reads the text.
  const manifest = isUtf8(manifestBytes) && readManifest(manifestBytes.toString("utf8"));
  if (!manifest || manifestBytes.length > MAX_MANIFEST_CHARS) throw new Stop("bleh-update.json is not a manifest.");
  const list = isUtf8(listBytes) && readList(listBytes.toString("utf8"));
  if (!list || listBytes.length > MAX_LIST_CHARS) throw new Stop("modules.json is not a module list.");
  if (manifest.file !== setupName || manifest.version !== version) throw new Stop("bleh-update.json does not name the Setup exe in the folder.");
  if (!sameFile(manifest, await readFile(path.join(folder, setupName)))) throw new Stop("The Setup exe does not match bleh-update.json.");

  const zips = [];
  for (const entry of list.modules) {
    if (entry.comingSoon) continue;
    if (!ZIP.test(entry.file)) throw new Stop("modules.json names a file that is not a module zip.");
    if (!names.includes(entry.file)) throw new Stop("A zip named in modules.json is not in the folder.");
    if (!sameFile(entry, await readFile(path.join(folder, entry.file)))) throw new Stop("A zip does not match modules.json.");
    zips.push(entry.file);
  }
  const allowed = new Set([MANIFEST, MODULE_LIST, setupName, ...zips]);
  if (names.some((n) => !allowed.has(n))) throw new Stop("The folder holds a file that is not part of the release.");
  return { version, manifestBytes, listBytes };
}

function readKey(env) {
  const text = env[KEY_ENV] ?? "";
  if (text.trim() === "") throw new Stop("No signing key is set.");
  let key;
  try {
    key = createPrivateKey({ key: text, format: "pem" });
  } catch {
    throw new Stop("The signing key could not be read.");
  }
  if (key.asymmetricKeyType !== "ed25519") throw new Stop("The signing key is not an Ed25519 key.");
  return key;
}

export async function signFolder(folder, env, expected) {
  if (!hashOk(expected?.manifest) || !hashOk(expected?.list)) throw new Stop("The two file hashes are missing.");
  if (typeof folder !== "string" || !folder) throw new Stop("The folder could not be read.");
  folder = path.resolve(folder);
  const key = readKey(env);
  const { version, manifestBytes, listBytes } = await checkFolder(folder, expected);
  const publicKey = createPublicKey(key);
  const signed = [];
  for (const [name, bytes] of [[MANIFEST, manifestBytes], [MODULE_LIST, listBytes]]) {
    const signature = sign(null, bytes, key);
    if (!verify(null, bytes, publicKey, signature)) throw new Stop("A signature did not check out.");
    signed.push([`${name}.sig`, `${signature.toString("base64")}\n`]);
  }
  for (const [name, text] of signed) await writeFile(path.join(folder, name), text, "utf8");
  const publicText = publicKey.export({ format: "der", type: "spki" }).toString("base64");
  return `Signed bleh ${version}. Public key: ${publicText}`;
}

if (process.argv[1] !== undefined && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [folder, manifest, list] = process.argv.slice(2);
  signFolder(folder, process.env, { manifest, list }).then(
    (line) => {
      console.log(line);
      process.exit(0);
    },
    (error) => {
      console.log(error instanceof Stop ? error.message : "Signing failed.");
      process.exit(1);
    },
  );
}
