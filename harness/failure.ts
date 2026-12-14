// The verifier's internal failure records (GB-1). failure() brands every record it
// makes, and isFailure() tests only that brand, so decoded CBOR (a plain object from
// decodeCbor, even one holding ok: false, result: "conformant") can never pass for
// an internal failure at a decode boundary. Split out of verifier.ts, which the size
// ratchet pins; pyref needs no mirror: its failures are raised ValidationErrors.
import type { B1Failure, B1ReasonCode } from "./verifier";

const FAILURES = new WeakSet<object>();

export function failure(step: number, reason: B1ReasonCode, path?: string, indeterminate = false): B1Failure {
  const issue: B1Failure = { ok: false, result: indeterminate ? "indeterminate" : "nonconformant", reason, step, ...(path === undefined ? {} : { path }) };
  FAILURES.add(issue);
  return issue;
}

export function isFailure(value: unknown): value is B1Failure {
  return FAILURES.has(value as object);
}
