import { createHash } from "node:crypto";
import { readdir, readFile, stat } from "node:fs/promises";
import { resolve } from "node:path";
import { isatty } from "node:tty";

export interface HygieneSweepOptions {
  readonly canary: string;
  readonly roots: readonly string[];
  /**
   * Roots scanned with ONLY the irreversible (hash) transforms. A raw or
   * percent-encoded short secret collides with arbitrary text as a substring
   * (a 4-char password matches committed hex everywhere), so the reversible
   * transforms are credible only inside freshly-generated artifact trees.
   * Use this for the committed source tree (G5-D2b-011).
   */
  readonly hashOnlyRoots?: readonly string[];
  readonly digestUsername?: string;
  readonly digestRealm?: string;
  /**
   * CLI: roots are walked as supplied, never lexically normalized, so the filesystem resolves `..` and a printed
   * path keeps every character of the supplied spelling (a trailing `/` can be the last character of a Base64 form).
   * A missing root, a descendant raising ENOENT, or a root that is neither a file nor a directory fails the sweep
   * instead of being skipped.
   */
  readonly strictRoots?: boolean;
}

export interface HygieneHit {
  readonly path: string;
  readonly transform: string;
}

// Irreversible transforms: 32/64-char hex whose appearance in any file is an
// unambiguous leak signal (chance collision is negligible).
const IRREVERSIBLE_TRANSFORMS = new Set(["md5_literal", "sha256_literal", "digest_ha1", "digest_ha1_sha256"]);

const SKIP_DIRECTORIES = new Set([".git", "node_modules", "__pycache__"]);

function md5(value: string): string {
  return createHash("md5").update(value, "utf8").digest("hex");
}

function sha256(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

export function canaryTransforms(options: Pick<HygieneSweepOptions, "canary" | "digestUsername" | "digestRealm">): ReadonlyMap<string, Uint8Array> {
  if (!options.canary) throw new Error("canary must be non-empty");
  const values = new Map<string, string>([
    ["literal", options.canary],
    ["base64", Buffer.from(options.canary, "utf8").toString("base64")],
    ["percent_encoded", encodeURIComponent(options.canary)],
    ["md5_literal", md5(options.canary)],
    ["sha256_literal", sha256(options.canary)],
  ]);
  if (options.digestUsername !== undefined && options.digestRealm !== undefined) {
    values.set("digest_ha1", md5(`${options.digestUsername}:${options.digestRealm}:${options.canary}`));
    values.set("digest_ha1_sha256", sha256(`${options.digestUsername}:${options.digestRealm}:${options.canary}`));
  }
  return new Map([...values].map(([name, value]) => [name, new TextEncoder().encode(value)]));
}

async function filesUnder(path: string, strict = false, isRoot = true): Promise<string[]> {
  const info = await stat(path);
  if (info.isFile()) return [path];
  if (!info.isDirectory()) {
    if (strict && isRoot) throw new Error(`root is neither a regular file nor a directory: ${path}`);
    return [];
  }
  const entries = await readdir(path, { withFileTypes: true });
  const child = (name: string): string => strict ? `${path.endsWith("/") ? path : `${path}/`}${name}` : resolve(path, name);
  const nested = await Promise.all(entries
    .filter((entry) => !(entry.isDirectory() && SKIP_DIRECTORIES.has(entry.name)))
    .map((entry) => filesUnder(child(entry.name), strict, false)));
  return nested.flat();
}

export async function sweepCanary(options: HygieneSweepOptions): Promise<HygieneHit[]> {
  const transforms = canaryTransforms(options);
  const collect = async (rawRoots: readonly string[]): Promise<Set<string>> => {
    const roots = [...new Set(options.strictRoots ? rawRoots : rawRoots.map((root) => resolve(root)))];
    const groups = await Promise.all(roots.map(async (root) => {
      try { return await filesUnder(root, options.strictRoots); } catch (error) {
        if ((error as NodeJS.ErrnoException).code === "ENOENT" && !options.strictRoots) return [];
        throw error;
      }
    }));
    return new Set(groups.flat());
  };
  const fullFiles = await collect(options.roots);
  const hashOnlyFiles = await collect(options.hashOnlyRoots ?? []);
  const hits: HygieneHit[] = [];
  const scan = async (files: Set<string>, hashOnly: boolean): Promise<void> => {
    for (const path of files) {
      if (hashOnly && fullFiles.has(path)) continue; // scanned in the full pass
      const contents = Buffer.from(await readFile(path));
      for (const [name, needle] of transforms) {
        if (hashOnly && !IRREVERSIBLE_TRANSFORMS.has(name)) continue;
        if (contents.indexOf(needle) >= 0) hits.push({ path, transform: name });
      }
    }
  };
  await scan(fullFiles, false);
  await scan(hashOnlyFiles, true);
  return hits;
}

const USAGE = "usage: printf '%s\\n' \"$CANARY\" | bun run demo/hygiene-sweep.ts [--username U --realm R] [--root PATH ...]\n"
  + "The canary is read from stdin (not a terminal); exactly one final LF is removed. --canary is retired.";

function usage(): never {
  process.stderr.write(`${USAGE}\n`);
  process.exit(2);
}

// Validates the whole command line before stdin is read or any root is walked.
function parseArgs(argv: readonly string[]): { roots: string[]; username?: string; realm?: string } {
  const roots: string[] = [];
  const named: { username?: string; realm?: string } = {};
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i]!;
    if (flag !== "--root" && flag !== "--username" && flag !== "--realm") usage();
    const value = argv[i + 1];
    if (!value || value.startsWith("--")) usage();
    i++;
    if (flag === "--root") roots.push(value);
    else named[flag === "--username" ? "username" : "realm"] = value;
  }
  // Digest HA1 needs both; one alone would silently skip both HA1 checks.
  if ((named.username === undefined) !== (named.realm === undefined)) usage();
  return { roots, ...named };
}

if (import.meta.main) {
  const args = parseArgs(process.argv.slice(2));
  if (isatty(0)) usage();
  let input: string;
  try {
    input = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(await Bun.stdin.bytes());
  } catch {
    usage();
  }
  const canary = input.endsWith("\n") ? input.slice(0, -1) : input;
  if (!canary) usage();
  // Every form the sweep searches for (literal, Base64, percent-encoded, the hashes, and the Digest HA1 forms when
  // --username and --realm are given) is replaced wherever a path is printed. Forms are decoded losslessly (a leading
  // U+FEFF is kept). Every occurrence of every form is found in the original text, and overlapping matches merge into
  // one marker: replacing one match and resuming after it would leave the rest of an overlapping form readable
  // (canary "s3cc" in "s3cczNjYw==" would print "[canary]zNjYw==", from which the secret is recoverable).
  const forms = [...canaryTransforms({ canary, digestUsername: args.username, digestRealm: args.realm }).values()]
    .map((needle) => new TextDecoder("utf-8", { ignoreBOM: true }).decode(needle));
  const redact = (text: string): string => {
    const spans: [number, number][] = [];
    for (const form of forms) for (let at = text.indexOf(form); at >= 0; at = text.indexOf(form, at + 1)) spans.push([at, at + form.length]);
    spans.sort((a, b) => a[0] - b[0]);
    const merged: [number, number][] = [];
    for (const [start, end] of spans) {
      const last = merged.at(-1);
      if (last && start < last[1]) last[1] = Math.max(last[1], end);
      else merged.push([start, end]);
    }
    let out = "";
    let cursor = 0;
    for (const [start, end] of merged) { out += `${text.slice(cursor, start)}[canary]`; cursor = end; }
    return out + text.slice(cursor);
  };
  const roots = args.roots.length ? args.roots : [process.cwd()];
  let hits: HygieneHit[];
  try {
    hits = await sweepCanary({ canary, roots, digestUsername: args.username, digestRealm: args.realm, strictRoots: true });
  } catch (error) {
    process.stderr.write(`sweep incomplete: ${redact(error instanceof Error ? error.message : String(error))}\n`);
    process.exit(3);
  }
  if (hits.length) {
    for (const hit of hits) process.stderr.write(`${hit.transform}: ${redact(hit.path)}\n`);
    process.exitCode = 1;
  } else {
    console.log(`secret hygiene sweep clean across ${roots.length} root(s)`);
  }
}
