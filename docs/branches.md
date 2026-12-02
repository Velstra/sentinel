# Branches, tags and maintenance releases

This policy covers sentinel, fabric, wren and cloud. The release mechanics
are in [releases.md](releases.md); the pull requests velstra[bot] opens for
them are in [bot.md](bot.md).

## Sentinel

- `main` is the next minor release (X.Y+1.0). Features land here.
- `release/X.Y` is the maintenance line of X.Y: it produces X.Y.1, X.Y.2, ...
  It is cut from `main` at the X.Y.0 tag and receives fixes only: security
  fixes, regressions, base-system (nixpkgs) updates and the release chores.
- Only the newest `release/X.Y` is maintained. When X.Y+1.0 ships, its
  predecessor's branch stays as history and stops receiving changes.
- Tags: `vX.Y.Z` (and `vX.Y.Z-rc.N`), GPG-signed by the maintainer, on
  `main` for X.Y.0 and on `release/X.Y` for X.Y.Z. A tag never moves.

### Fixes land on the maintenance branch first, then merge forward

A fix that both lines need is merged into `release/X.Y` by pull request, and
`release/X.Y` is then merged into `main` with a merge commit (velstra[bot]
opens that pull request when the branch is ahead). Not cherry-picks from
`main`, because:

- every maintenance tag stays an ancestor of `main`, so `git branch
  --contains`/`git tag --merged main` answer "is this fix in main" exactly;
  a cherry-pick creates a second commit that tools cannot match to the first;
- a fix cannot be forgotten on `main`: the forward merge carries everything,
  and an unmerged maintenance commit is visible as "release/X.Y is ahead";
- the maintenance line gets the fix reviewed against the code it ships in,
  and conflicts with newer work are resolved once, on the `main` side.

Rules that follow from it:

- Merge forward with a merge commit, never squash or rebase.
- Never merge `main` into `release/X.Y`.
- A change that only `main` needs goes to `main` directly. A fix that
  reached `main` first is ported to `release/X.Y` by its own pull request
  (`git cherry-pick -x` is fine for that port); the forward merge then
  resolves to `main`'s version.
- Conflicts on the version line (`Cargo.toml`, `Cargo.lock`) and in
  `CHANGELOG.md` keep `main`'s content plus the maintenance release section.

## fabric and wren

No release branches. Both are consumed by Sentinel as source pinned to an
exact commit (`flake.nix`), and their crates are released from `main` with
their own versions (`vA.B.C`). The commit each Sentinel release ships is
marked with a cohort tag `sentinel-vX.Y.Z` in each repository, signed by the
maintainer. `main` of Sentinel follows their `main`; `release/X.Y` of
Sentinel moves its pins only by hand, to a reviewed commit on their `main`.

If a maintenance release ever needs a fabric or wren fix while their `main`
already carries incompatible next-minor work, cut `release/sentinel-X.Y`
there from the last `sentinel-vX.Y.Z` tag, merge it forward the same way,
and extend the Enterprise source-history check, which today accepts fabric
and wren commits only from `main`.

## cloud

No release branches: one line, released from `main` as `vA.B.C`.

## Pull request branches

Everything under `release/` is protected like `main` (see
[bot.md](bot.md#branch-and-tag-rules)), so only `release/X.Y` itself lives
there. Pull request branches use `fix/...`, `feat/...`, `chore/...`, or
`prep/X.Y.Z-topic` for release work. velstra[bot] writes only `bot/*`.
