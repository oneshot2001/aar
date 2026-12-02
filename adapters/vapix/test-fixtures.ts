// Shared offline fixtures for the VAPIX adapter tests: the mock camera and the runtime config that points at it.
import { join } from "node:path";
import type { VapixRuntimeConfig } from "./config";
import type { MockVapixConfig } from "./mock/server";

export function testMockConfig(password = "offline-test-password"): MockVapixConfig {
  return {
    username: "operator", password, realm: "test", presetBackendName: "preset-7", streamBackendProfile: "profile-1",
    model: "mock", firmware: "mock", serial: "mock", baseline: { pan: 0, tilt: 0, zoom: 1 },
    safePreset: { pan: 5, tilt: 3, zoom: 2 }, settlingReads: 1,
  };
}

export function testRuntimeConfig(root: string): VapixRuntimeConfig {
  return {
    targets: {
      "ptz-primary": { baseUrl: "http://mock-vapix.invalid", username: "operator", credentialReference: "camera" },
      "fixed-primary": { baseUrl: "http://mock-vapix.invalid", username: "operator", credentialReference: "camera" },
    },
    witnessProxyUrl: "http://witness.invalid",
    presetMappings: { "gate5-safe": "preset-7" },
    presetPositions: { "gate5-safe": { pan: 5, tilt: 3, zoom: 2 } },
    streamProfileMappings: { test: "profile-1" },
    positionTolerance: { pan: 0, tilt: 0, zoom: 0 },
    pollIntervalMs: 1, settlingDeadlineMs: 100, requestTimeoutMs: 100,
    streamMinimumPayloadBytes: 16, exclusiveControl: true, recoveryDirectory: join(root, "recovery"),
  };
}
