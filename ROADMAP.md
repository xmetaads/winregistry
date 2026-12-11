# Roadmap

The roadmap records outcomes, not promised dates. An item moves to a release
only after its safety contract and verification evidence exist.

## First public preview

- Publish x64 and ARM64 executables, SHA-256 checksums, CycloneDX SBOM, and
  GitHub build provenance. The assembled directory must first pass the shared
  local/CI release identity and asset validators.
- Run the post-publication smoke workflow against the downloadable x64 asset.
- Decide whether the preview may be unsigned. The workflow now fails closed
  unless signing succeeds or an owner explicitly sets
  `ALLOW_UNSIGNED_PREVIEW=true`; production use requires an Authenticode
  signing identity.
- Deploy winregistry.org only when its download and version claims match the
  published GitHub release.
- Enable private vulnerability reporting, Dependabot alerts, and code scanning
  in repository settings; repository workflows/configuration are already
  supplied for Dependabot and CodeQL.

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

1. **First downloadable release.** The largest product gap is not a command:
   cut a preview tag so the release, smoke and website-download paths run for
   real. Needs the owner's unsigned-preview decision.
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
