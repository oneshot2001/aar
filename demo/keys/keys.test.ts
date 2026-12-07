import { mkdtemp, readFile, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, test } from "bun:test";
import { DEMO_KEY_ROLES, generateDemoKeys, loadDemoKeys } from "./keys";

describe("demo key generation", () => {
  test("writes distinct P-256 roles and reloads them", async () => {
    const root = await mkdtemp(join(tmpdir(), "aar-demo-keys-"));
    const privateDirectory = join(root, "keys");
    const publicOutput = join(root, "public.json");
    const generated = await generateDemoKeys(privateDirectory, publicOutput);
    const loaded = await loadDemoKeys(privateDirectory);
    expect(new Set(DEMO_KEY_ROLES.map((role) => Buffer.from(generated[role].kid).toString("hex"))).size).toBe(DEMO_KEY_ROLES.length);
    expect(Buffer.from(loaded.ep.kid).equals(Buffer.from(generated.ep.kid))).toBeTrue();
    expect((await stat(join(privateDirectory, "agent.private.json"))).mode & 0o777).toBe(0o600);
    expect((await readFile(publicOutput, "utf8")).includes("private_key")).toBeFalse();
  });
});

test("loadDemoKeys rejects a key file that fails a check", async () => {
  const { cp, rm, writeFile } = await import("node:fs/promises");
  const root = await mkdtemp(join(tmpdir(), "aar-demo-keys-reject-"));
  try {
    const generatedDirectory = join(root, "keys");
    await generateDemoKeys(generatedDirectory);
    const read = async (directory: string, role: string): Promise<Record<string, unknown>> =>
      JSON.parse(await readFile(join(directory, `${role}.private.json`), "utf8"));
    const anchor = await read(generatedDirectory, "anchor");
    const cases: Array<[string, string, (stored: Record<string, unknown>) => Record<string, unknown>, string]> = [
      ["version", "agent", (stored) => ({ ...stored, version: 2 }), "invalid demo key file for agent"],
      ["role", "ep", (stored) => ({ ...stored, role: "agent" }), "invalid demo key file for ep"],
      ["kid", "authority", (stored) => ({ ...stored, kid: anchor.kid }), "demo key integrity check failed for authority"],
      ["spki", "authority", (stored) => ({ ...stored, spki: anchor.spki }), "demo key integrity check failed for authority"],
      ["public_key", "authority", (stored) => ({ ...stored, public_key: anchor.public_key }), "demo key integrity check failed for authority"],
      ["shared key", "outcome", () => ({ ...anchor, role: "outcome" }), "demo roles must use distinct keys"],
    ];
    for (const [label, role, change, message] of cases) {
      const directory = join(root, label);
      await cp(generatedDirectory, directory, { recursive: true });
      await writeFile(join(directory, `${role}.private.json`), `${JSON.stringify(change(await read(directory, role)), null, 2)}\n`);
      await expect(loadDemoKeys(directory)).rejects.toThrow(message);
    }
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
