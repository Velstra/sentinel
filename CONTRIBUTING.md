# Contributing

Open a pull request with a focused change, reproduction and regression test.
Run `cargo fmt --all -- --check`, `cargo clippy --all-targets -- -D warnings`
and `cargo test --workspace --locked` before requesting review. For a console
change, also run in `ui/`: `npm ci`, `npm run typecheck`,
`npm run format:check`, `npm test`, `npm run check:assets` and
`npm run build`, and commit the rebuilt `ui/dist` bundle.

## Merge gates

Every pull request runs the Public CI checks, `console-ui` and
`appliance-evidence` on its head commit. Public CI stays on GitHub's runners
without secrets; it does not run the VM suite. A change to anything the
appliance is built from therefore needs VM evidence for its exact head
commit: after review, a maintainer runs the Appliance regressions workflow
for that commit, which posts the `appliance/vm-regressions` status and
re-runs `appliance-evidence`. Without that evidence the check fails; it never
passes by default. The contract, the VM check set and its limits are in
[Select a verification test](docs/src/reference/tests.md#merge-gates).

## Branches

Open pull requests against `main`. A fix for the current release line goes
to `release/X.Y` instead and reaches `main` by a forward merge; see
[docs/branches.md](docs/branches.md). Pull requests from velstra[bot]
([docs/bot.md](docs/bot.md)) are reviewed like any other.

## Developer Certificate of Origin

Contributions use the [Developer Certificate of Origin](DCO) (DCO 1.1)
instead of a CLA. By signing off a commit you certify that you wrote it, or
otherwise have the right to submit it under the project's license. There is
nothing else to sign.

Sign off every commit with `git commit -s`. Git adds a trailer with the name
and email of the commit author:

    Signed-off-by: Your Name <you@example.org>

The `DCO` check on your pull request fails if a commit lacks it. To fix the
last commit, run `git commit --amend -s --no-edit`; to fix every commit on
your branch, run `git rebase --signoff origin/main`. Then push with
`git push --force-with-lease`.

Your contribution is licensed under this repository's license,
AGPL-3.0-or-later (`LICENSE`): the same terms you received the code under.
You keep the copyright in your contribution.

## Security

For vulnerabilities, follow `SECURITY.md` instead of opening a public issue.
For help, see `SUPPORT.md`.
