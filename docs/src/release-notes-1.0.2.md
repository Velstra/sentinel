# Sentinel 1.0.2 release notes

Sentinel 1.0.2 is a maintenance release of 1.0. It fixes two update-status
defects and a commit-rate defect in two services, moves the image to a current NixOS 26.05 package set with Linux
6.18.66, and changes how releases are built and published. Nothing in the
configuration language, the compiled policy or the HA protocol changes, so a
1.0.1 configuration loads unchanged and an HA pair upgrades warm, one member
after the other. Everything that changed is listed in the
[changelog](https://github.com/Velstra/sentinel/blob/release/1.0/CHANGELOG.md).

## Before you upgrade

Nothing to prepare beyond what [1.0.1](release-notes-1.0.1.md#before-you-upgrade)
asked for when you come from 1.0.0. From 1.0.1, stage and boot the update as
usual.

## Update jobs and status

- **A job the CLI just created is no longer reported as missing.** The API
  answers a job lookup (`GET /api/v1/system/updates/jobs/<id>`) from an
  observation it caches for up to 5 s. A job created after that observation,
  by `sentinel system update …` or by another request, was answered
  `404 That update job is not retained on this appliance` for about half a
  second, although it existed; a client that believed the 404 stopped
  following a real update. The API now answers `503` with `Retry-After` until
  an observation that began after the first miss has been collected, and only
  then `404`. Clients that already retry a 503 need no change; an id that
  never existed still ends in 404.
- **`sentinel system status` works on an image without a comparable
  version.** When the running image's `IMAGE_VERSION` was missing or not a
  release number, `status` (and the API's update observation) failed outright.
  It now reports `unavailable = "unsupported-runtime"` with no check or stage
  offered, like every other unsupported runtime.
- `checks.update-job-observation` boots the signed image, creates jobs with
  the CLI and polls the API from the moment each job exists: only 200 or a 503
  retry is accepted, and an unknown id must still end in 404.

## Services

- **Five quick commits no longer leave IDS blocking or the broadcast relay
  off.** Every `commit` restarted the alert watcher (`block-on-alert`) and the
  broadcast relay. Five commits within ten seconds, from a script, the API or
  a quick hand, tripped systemd's start limit: the unit stayed failed until
  the next commit, with no blocking on alerts or no relaying in between (the
  failure alert did fire). The watcher now restarts only when its own settings
  or the detector changed, and neither unit has a start limit; a crashing
  daemon is still paced by its restart delay.

## Image and kernel

- **NixOS 26.05 as of 2026-12-01** (nixpkgs `8c5f4a7`, was `f684076` of
  2026-11-16). The release check that refuses a nixpkgs pin older than 21 days
  passes again.
- **Linux 6.18.66**, the newest 6.18 longterm release, built from the package
  set's own kernel source; 1.0.1 built 6.18.65 from a source newer than its
  package set. The trimmed kernel configuration is unchanged.
- Besides the kernel and Sentinel itself, the only package that changes in
  the system closure is BIND 9.20.30 → 9.20.31 (its library and the
  `host` tool).
- The security backports of 1.0.1 (glibc 2.42-113, krb5 1.22.3, SQLite 3.54.1,
  Go 1.26.11 for lego, dnsproxy and captree, and the others in
  `nix/security-backports.nix`) are still needed on this package set and still
  ship.
- The release CVE gate's kernel baseline is the per-CVE CNA triage of 6.18.66
  (`scripts/cve-waivers.json`).

## Release pipeline

These change how a release is made, not what runs on the appliance.

- Reads from the GitHub API are retried after a transport failure (a broken
  HTTP/2 stream, a reset connection, EOF, a TLS or I/O timeout, a proxy's
  502/503/504), not only after a server error. Any other answer still fails
  the run; writes are never repeated.
- A patch release is dispatched, signed and published from its maintenance
  branch (`release/1.0` for 1.0.z), which releases its own series only.
  Publication requires the maintainer's signed, annotated release tag on the
  qualified commit; the workflow never creates a tag.
- Approvals: signing keeps a reviewer and the 30-minute wait; attestation has
  neither, and every branch that may enter it must be protected; publication
  needs a reviewer without a wait.
- Python bytecode no longer enters the build source, so a checkout no longer
  changes the derivations: what the release ships is what the regressions
  tested.
- CI builds the appliance kernel and the other slow packages once per branch
  and shares them through a signed cache; no result depends on the cache.
- Regression checks with tight timing bounds always run on GitHub-hosted
  runners.

## Known limitations

The [1.0.1 known limitations](release-notes-1.0.1.md#known-limitations) still
apply. 1.0.2 stays on NixOS 26.05, which still receives security updates. The
move to NixOS 26.11, planned for 1.0.2, follows in the next release, after
26.11's stable release and before 26.05 support ends.
