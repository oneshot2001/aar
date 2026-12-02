// Reading a VAPIX reply body: its application status and, for a position query, the position it reports.
import type { VapixPosition } from "./config";
import type { DigestResponse } from "./digest";

function responseText(response: DigestResponse): string {
  return new TextDecoder("utf8", { fatal: false }).decode(response.body);
}

export function applicationStatus(response: DigestResponse): string {
  if (response.status < 200 || response.status >= 300) return `http_rejected_${response.status}`;
  const text = responseText(response).trim();
  if (/^(?:error\s*[:=]|error\b|failed\b)/i.test(text) || /(?:^|\n)error\s*=/i.test(text)) return "vapix_application_error";
  return "ok";
}

export function parsePosition(response: DigestResponse): VapixPosition | undefined {
  if (applicationStatus(response) !== "ok") return undefined;
  const fields = responseText(response).split(/\r?\n/).filter(Boolean).map((line) => {
    const at = line.indexOf("=");
    return at < 1 ? [line.trim().toLowerCase(), ""] : [line.slice(0, at).trim().toLowerCase(), line.slice(at + 1).trim()];
  });
  // An empty field is no position: Number("") is 0, which would read as a real 0,0,0 baseline. Every occurrence counts,
  // so a repeated axis whose earlier value is empty is not rescued by a later one.
  if (fields.some(([name, value]) => (name === "pan" || name === "tilt" || name === "zoom") && !value)) return undefined;
  const values = Object.fromEntries(fields);
  const position = { pan: Number(values.pan), tilt: Number(values.tilt), zoom: Number(values.zoom) };
  return Object.values(position).every(Number.isFinite) ? position : undefined;
}
