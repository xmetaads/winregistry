# Roadmap

The roadmap records outcomes, not promised dates. An item moves to a release
only after its safety contract and verification evidence exist.

## First public preview — shipped as v0.4.0 (2026-12-11)

- Done: x64 and ARM64 executables, SHA256SUMS, CycloneDX SBOM and GitHub build
  provenance, published after the shared identity and asset validators passed.
- Done: the owner chose an unsigned preview (`ALLOW_UNSIGNED_PREVIEW=true`);
  production use still requires an Authenticode signing identity.
- Done: winregistry.org download and version claims match the release.
- Open: the post-publication smoke workflow did not trigger automatically
  (see item 1 below); the same checks were run manually against the
  downloaded assets — checksums, `--version`, `--help`, `--self-check`.
- Open: enable private vulnerability reporting and Dependabot alerts in
  repository settings.

## Hardening

- Expand the implemented versioned CLI-output schema catalog with every future
  command and validate additional environment-dependent variants in CI.
- Detached external audit anchors, cross-file rotation, continuity verification,
  and optional HMAC-SHA256 anchor authentication are implemented. Unsigned v1
  checkpoints remain readable; keyed writes use downgrade-resistant v2.
- Expand parser fuzz corpora from every future regression. Direct libFuzzer
  targets, scheduled AddressSanitizer smoke, large-data parser/hive benchmarks,
  and a Registry.pol quadratic-time fix are implemented.
- Compatibility runs on every claimed Windows version and ARM64 hardware.

## Next capabilities (assessed 2026-12-11)

The registry core (reg.exe parity plus planning, offline hives, audit and
atomic batches) is complete; `env` shipped as the first Windows-configuration
command built on it. Candidates, in priority order, each bound by the
non-admin contract and the `<2 MiB` size budget (~74 KB left):

1. **Signed release.** v0.4.0 shipped on 2026-12-11 as an unsigned preview
   (x64/ARM64, SHA256SUMS, SBOM, provenance). Next: an Authenticode identity so
   AppLocker/WDAC can allow regx by publisher, and run the release smoke
   workflow automatically (a release published with `GITHUB_TOKEN` does not
   trigger it; dispatch it from the release job or use a PAT/App token).
2. **`env` follow-ups.** `env path add --require-existing`, `env export`/
   `env import` of a user environment profile through the existing JSON
   writer, and a `--machine` view of the effective merged PATH.
3. **Per-user file associations (`assoc`).** ProgID and extension mappings
   under `HKCU\Software\Classes` are writable without elevation. `UserChoice`
   is hash-protected and must be reported as not settable, never forged.
4. **Distribution manifests.** winget and Scoop manifests generated from the
   release checksums once a release exists.
5. **Website.** A release-driven version/download block, and a changelog page
   rendered from `CHANGELOG.md`.

Deliberately excluded: writing `Run`/`RunOnce` autostart entries (a persistence
pattern endpoint protection flags), and anything that needs elevation.

See [docs/PROJECT_AUDIT.md](docs/PROJECT_AUDIT.md) for evidence, constraints,
and implementation order. Feature proposals belong in the structured GitHub
feature-request form.
