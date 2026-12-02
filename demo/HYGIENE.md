# Secret hygiene v2 sweep

Run after the demo, including every emitted/captured location:

```sh
printf '%s\n' "$CANARY" | bun run demo/hygiene-sweep.ts \
  --username "$DIGEST_USER" --realm "$DIGEST_REALM" \
  --root . \
  --root ~/.aar-demo/artifacts \
  --root /path/to/argv-env-log-temp-pcap-har-captures
```

The canary is read from stdin, never from the command line: exactly one final
LF is removed as framing, a leading U+FEFF is kept, and a terminal on stdin is
refused. Use a shell-builtin `printf` with tracing disabled and a non-exported
`CANARY`, or pipe the credential source directly. The retired `--canary` flag
is refused with exit 2, but a legacy invocation still exposes its value to the
process list even when refused.

The sweep checks the literal canary, Base64, percent-encoded form, MD5 and
SHA-256 of the literal, and both MD5 and SHA-256 Digest HA1 forms
(`H(username:realm:canary)`). It recursively scans
binary and text artifacts. Private key directories should not be included;
credential capture locations must be included. A hit exits 1 and prints only
the transform name and file path, never the secret; in a printed path, the
canary and every form of it the sweep checks for are replaced by `[canary]`. A usage error exits 2 with
nothing on stdout; `--username` and `--realm` go together or not at all. Roots
are walked as given (the filesystem resolves `..`), so a printed path keeps the
spelling you supplied. A filesystem error, a missing root, or a root that is
neither a file nor a directory ends the sweep with exit 3 (incomplete, not
clean), its message redacted the same way.
