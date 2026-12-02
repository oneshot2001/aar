import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, test } from "bun:test";
import { id16 } from "../../harness/crypto";
import { toHex } from "../../harness/cbor";
import { buildCommandManifest } from "../../demo/ep/command-manifest";
import { produce } from "../../demo/ep/producer";
import { DurableInvocationJournal } from "../../demo/ep/journal";
import { LocalRfc6962Log } from "../../demo/anchor/log";
import { generateDemoKeys } from "../../demo/keys/keys";
import { AppendOnlyWitnessLog } from "../../demo/witness/log";
import { VapixAdapter } from "./adapter";
import type { HttpTransport } from "./digest";
import { MockVapixBackend } from "./mock/server";
import { InMemoryWitnessTransport } from "./mock/transport";
import { testMockConfig, testRuntimeConfig } from "./test-fixtures";

describe("VAPIX adapter", () => {
  test("treats an empty position field as no position", async () => {
    const parent = await mkdtemp(join(tmpdir(), "aar-vapix-empty-position-"));
    try {
      // Stand-in secret only, never a real credential: it must not reach the witness log, the bundle, the journal or the result.
      const password = "stand-in-pw-7c1e";
      // baseline: replaces only the first successful position reply (the baseline read); afterDispatch: replaces only the first
      // position reply after the preset move; afterRestore: replaces every successful position reply after the restore move
      // (the request carrying pan/tilt/zoom), or with firstOnly only the first of them.
      // preset: the mock's safe preset and the configured expected preset (default 5,3,2, as in testMockConfig/testRuntimeConfig).
      const run = async (label: string, replace: { baseline?: string; afterDispatch?: string; afterRestore?: string; firstOnly?: boolean; applicationError?: boolean }, preset = { pan: 5, tilt: 3, zoom: 2 }) => {
        const root = await mkdtemp(join(parent, "run-"));
        const backend = new MockVapixBackend({ ...testMockConfig(password), safePreset: preset });
        if (replace.applicationError) backend.setFaultMode("application-error");
        const witnessPath = join(root, "witness.jsonl");
        const inner = new InMemoryWitnessTransport(backend, witnessPath);
        let positionReads = 0;
        let restoreSent = false;
        let presetSent = false;
        let readsAfterPreset = 0;
        let readsAfterRestore = 0;
        // Position reads since the most recent restore dispatch: reset by each one, so a read before a later restore never counts for it.
        let readsSinceLastRestore = 0;
        let restoreRequest: number[] | undefined;
        const httpTransport: HttpTransport = {
          async exchange(request) {
            const response = await inner.exchange(request);
            if (response.status === 200 && request.url.searchParams.has("pan")) { restoreSent = true; readsSinceLastRestore = 0; }
            if (response.status === 200 && request.url.searchParams.has("pan")) restoreRequest ??= ["pan", "tilt", "zoom"].map((name) => Number(request.url.searchParams.get(name)));
            if (response.status === 200 && request.url.searchParams.has("gotoserverpresetname")) presetSent = true;
            if (response.status !== 200 || request.url.searchParams.get("query") !== "position") return response;
            positionReads++;
            if (presetSent && !restoreSent) readsAfterPreset++;
            if (restoreSent) { readsAfterRestore++; readsSinceLastRestore++; }
            const body = positionReads === 1 && replace.baseline !== undefined ? replace.baseline
              : presetSent && !restoreSent && readsAfterPreset === 1 && replace.afterDispatch !== undefined ? replace.afterDispatch
              : restoreSent && replace.afterRestore !== undefined && (!replace.firstOnly || readsAfterRestore === 1) ? replace.afterRestore : undefined;
            return body === undefined ? response : { ...response, body: new TextEncoder().encode(body) };
          },
        };
        const credentials = { async get(reference: string) { return { reference, secret: password }; } };
        // restart: a fresh adapter over the same root and camera, as after a process restart.
        const restart = () => new VapixAdapter({ ...testRuntimeConfig(root), presetPositions: { "gate5-safe": preset } }, { credentials, httpTransport });
        const adapter = restart();
        const invocationId = id16(`empty-position-${label}`);
        const journalPath = join(root, "journal.jsonl");
        const bundlePath = join(root, "bundle.cbor");
        const result = await produce({
          scenarioId: "S6", evaluatedAt: 8_200_000, epochId: 3103,
          invocationId, correlationId: id16(`empty-position-correlation-${label}`), tenantId: id16("tenant"), siteId: id16("site"), targetId: id16("target"),
          targetLogicalName: "ptz-primary", actionName: "camera.ptz.preset", parameters: { preset_name: "gate5-safe" },
          delegationWindows: [{ notBefore: 8_199_000, notAfter: 8_201_000 }],
          bundlePath, trustPolicyPath: join(root, "bundle.policy.json"), witnessLogPath: witnessPath,
          journal: new DurableInvocationJournal(journalPath), anchorLog: new LocalRfc6962Log(join(root, "anchor.jsonl")),
          adapter, keys: await generateDemoKeys(join(root, "keys")),
        });
        for (const path of [witnessPath, journalPath, bundlePath]) expect(Buffer.from(await Bun.file(path).bytes()).includes(password)).toBeFalse();
        expect(JSON.stringify(result, (_key, value) => value instanceof Uint8Array ? toHex(value) : value)).not.toContain(password);
        const recoveryRecord = join(root, "recovery", `${toHex(invocationId)}.ptz-recovery.json`);
        return { result, backend, witnessPath, recoveryRecord, restart, invocationId, restoreRequest: () => restoreRequest, readsAfterPreset: () => readsAfterPreset, readsAfterRestore: () => readsAfterRestore, readsSinceLastRestore: () => readsSinceLastRestore };
      };
      const control = await run("control", {});
      expect(control.result.dispatchCount).toBe(1);
      expect(control.backend.counters().presetDispatches).toBe(1);
      expect(control.result.dispatchResult?.effect.backend_evidence.restore_verified).toBeTrue();
      expect(await Bun.file(control.recoveryRecord).exists()).toBeFalse();
      // Baseline acquisition: each body leaves at least one field empty, so there is no baseline and nothing is dispatched.
      for (const [label, body] of [["all", "pan=\ntilt=\nzoom=\n"], ["pan", "pan=\ntilt=0\nzoom=1\n"], ["tilt", "pan=7\ntilt=\nzoom=3\n"], ["zoom", "pan=0\ntilt=0\nzoom=\n"],
        ["blank", "pan= \ntilt=0\nzoom=1\n"], ["bare", "pan\ntilt=0\nzoom=1\n"], ["repeated", "pan=\npan=8\ntilt=0\nzoom=1\n"], ["prefix", "pan=8bad\ntilt=0\nzoom=1\n"]] as const) {
        const { result, backend, witnessPath } = await run(label, { baseline: body });
        expect(result.dispatchCount).toBe(0);
        expect(result.dispatchResult?.dispatched).toBeFalse();
        expect(result.dispatchResult?.effect.backend_evidence.application_status).toBe("baseline_position_unavailable");
        expect((result.wire.receipts.at(-1)!.fields.body as Record<string, unknown>).disposition).toBe("not_dispatched");
        expect(backend.counters().presetDispatches).toBe(0);
        expect(backend.counters().restoreDispatches).toBe(0);
        expect((await new AppendOnlyWitnessLog(witnessPath).entries()).filter((entry) => entry.action_bearing)).toHaveLength(0);
      }
      // Positive control: a repeated axis whose values are all present keeps the last one, and decimals and negatives parse.
      const valid = await run("valid-repeat", { baseline: "pan=3\npan=8.25\ntilt=-44.99\nzoom=1\n" });
      expect(valid.result.dispatchCount).toBe(1);
      expect(valid.restoreRequest()).toEqual([8.25, -44.99, 1]);
      expect(valid.result.dispatchResult?.effect.backend_evidence.restore_verified).toBeTrue();
      expect(await Bun.file(valid.recoveryRecord).exists()).toBeFalse();
      // Restore polling: a valid baseline and preset readback, then every reply after the restore move has an empty tilt
      // (0,0,1 is the real baseline, so a parse of empty as 0 would verify the restore).
      const restore = await run("restore", { afterRestore: "pan=0\ntilt=\nzoom=1\n" });
      expect(restore.result.dispatchCount).toBe(1);
      expect(restore.backend.counters().presetDispatches).toBe(1);
      expect(restore.backend.counters().restoreDispatches).toBe(1);
      expect(restore.result.dispatchResult?.effect.backend_evidence.restore_verified).toBeFalse();
      expect(await Bun.file(restore.recoveryRecord).exists()).toBeTrue();
      // Reconcile after a restart: a fresh adapter finds the retained record and restores again with the same unavailable
      // readback; still unverified, still kept. It must send the restore and read back, and never re-send the preset.
      const before = restore.backend.counters();
      const restarted = restore.restart();
      const command = buildCommandManifest({
        actionName: "camera.ptz.preset", targetId: id16("target"), targetLogicalName: "ptz-primary",
        parameters: { preset_name: "gate5-safe" }, invocationId: restore.invocationId,
      }, restarted.id, restarted.version);
      const reconciled = await restarted.reconcile(command, {
        invocationIdHex: toHex(restore.invocationId), commandDigestHex: toHex(command.command_digest), witnessLogPath: restore.witnessPath, observedAt: 8_200_001,
      });
      expect(reconciled.effect.backend_evidence.restore_verified).toBeFalse();
      expect(reconciled.effect.backend_evidence.application_status).toBe("outcome_unknown_restore_unverified");
      expect(await Bun.file(restore.recoveryRecord).exists()).toBeTrue();
      expect(restore.backend.counters().restoreDispatches).toBe(before.restoreDispatches + 1);
      expect(restore.backend.counters().presetDispatches).toBe(before.presetDispatches);
      expect(restore.readsSinceLastRestore()).toBeGreaterThan(0);
      // An empty reply is "no position yet", not the end of polling: one empty reply, then the real position, verifies on a later read.
      const retryRestore = await run("restore-retry", { afterRestore: "pan=0\ntilt=\nzoom=1\n", firstOnly: true });
      expect(retryRestore.backend.counters().restoreDispatches).toBe(1);
      expect(retryRestore.readsAfterRestore()).toBeGreaterThanOrEqual(2);
      expect(retryRestore.result.dispatchResult?.effect.backend_evidence.restore_verified).toBeTrue();
      expect(await Bun.file(retryRestore.recoveryRecord).exists()).toBeFalse();
      // The same holds for the preset settling poll: one empty reply, then the preset position, is device-acknowledged.
      // The preset is 5,0,2 here, so an empty tilt parsed as 0 would match on the first read (with tilt 3 it would not).
      const retryPreset = await run("preset-retry", { afterDispatch: "pan=5\ntilt=\nzoom=2\n" }, { pan: 5, tilt: 0, zoom: 2 });
      expect(retryPreset.readsAfterPreset()).toBeGreaterThanOrEqual(2);
      expect(retryPreset.result.dispatchResult?.effect.outcome_level).toBe("device_acknowledged");
      expect(retryPreset.result.dispatchResult?.effect.backend_evidence.restore_verified).toBeTrue();
      // The rejection readback (the preset command answers with a VAPIX application error): an empty tilt is no observation,
      // not a position outside the 5,3,2 preset.
      const rejected = await run("rejected", { applicationError: true, afterDispatch: "pan=5\ntilt=\nzoom=2\n" });
      expect(rejected.result.dispatchResult?.effect.outcome_level).toBe("unknown");
      expect(rejected.result.dispatchResult?.effect.backend_evidence.position_observation).toBe("unavailable");
    } finally {
      await rm(parent, { recursive: true, force: true });
    }
  });
});
