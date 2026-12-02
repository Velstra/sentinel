# velstra[bot]

velstra[bot] is a GitHub App owned by the Velstra organization. It opens
pull requests for routine release chores so that they trigger CI like any
other pull request (pull requests opened with the workflow `GITHUB_TOKEN`
do not). A maintainer reviews and merges every one of them.

## What it does

| Workflow | When | Pull request |
| --- | --- | --- |
| `bot-release-pr.yml` | dispatched with a version | `chore(release): X.Y.Z` on `main` (X.Y.0) or `release/X.Y` (X.Y.Z): `Cargo.toml`/`Cargo.lock` version, the `CHANGELOG.md` section, and the `docs/src/release-notes-X.Y.Z.md` skeleton linked from the book |
| `bot-pins.yml` | daily | `main` only: moves the `fabric` and `wren` pins to their `main`, re-locks them, and measures `ebpfHash` when fabric moved |
| `bot-nixpkgs.yml` | weekly | `main` and the newest `release/X.Y`: `nix flake update nixpkgs` and nothing else; the release gate refuses a nixpkgs pin older than 21 days |
| `bot-forward-merge.yml` | daily | `release/X.Y` into `main` when the maintenance branch has commits that `main` lacks ([branches](branches.md)) |

fabric, wren and cloud have their own `bot-release-pr.yml`. The private
repositories have equivalent workflows: the Enterprise source lock follows
new Sentinel release tags, and the website follows new releases.

## What it never does

- It holds no signing key and never signs an image, a checksum list or a tag.
  Its commits are created through the GitHub API, which signs them as
  velstra[bot]; that is GitHub's signature, not a release signature.
- It never creates or moves a tag. The maintainer signs and pushes `vX.Y.Z`
  (and the `sentinel-vX.Y.Z` cohort tags in fabric and wren).
- It never approves a deployment or a pull request, never merges, and never
  writes to `main` or `release/*`: it writes only `bot/*` branches.
- It cannot change workflows: the App has no `workflows` permission.

## Permissions

Repository permissions only, no organization permissions and no webhook:

| Permission | Access | Why |
| --- | --- | --- |
| Contents | read and write | create `bot/*` branches and their commits |
| Pull requests | read and write | open and update its pull requests |
| Metadata | read | mandatory for every App |

Each job mints an installation token for the current repository only, with
exactly the permissions that job needs, valid for at most one hour.

## How a run is built

Every workflow is dormant until the repository variable
`VELSTRA_BOT_CLIENT_ID` is set. The work is split in two jobs:

1. `prepare` runs the build tools (Nix, cargo-release) with a read-only
   `GITHUB_TOKEN` and no secret, and uploads a patch and the pull request
   text.
2. `bot-propose.yml` applies that patch to the tip of the base branch,
   refuses any changed path outside the calling workflow's allow-list, and
   only then mints the token and opens or updates the pull request.

The private key is a secret of the `velstra-bot` environment. Its deployment
branch policy allows only `main`, so a workflow edited on any other branch
cannot read it. Scheduled runs always use the workflow files on `main`.

## Branch and tag rules

The bot's `contents: write` would let it push to any branch that no rule
protects. Each public repository therefore needs a ruleset (Settings →
Rules → Rulesets) that the bot cannot bypass:

- Branches `main` and each `release/X.Y` (name them exactly; `release/*`
  would also match pull request branches): restrict deletions, block force
  pushes, require a pull request before merging. Bypass: Repository admin.
- Tags `v*` (and `sentinel-v*` in fabric and wren): restrict creations,
  updates and deletions. Bypass: Repository admin. Push the signed tag
  before the release workflow publishes; with the rule in place a release
  cannot create its tag implicitly.

Requiring signed commits is compatible: the bot's commits and merge commits
made on GitHub are signed by GitHub, and maintainer commits are GPG-signed.

## Branch names

`bot/release-X.Y.Z`, `bot/pins`, `bot/nixpkgs/<base>`. A run that finds its
pull request already up to date changes nothing. If GitHub refuses to update
a `bot/*` branch because the base branch changed a workflow file in between
(the App deliberately lacks `workflows`), delete that `bot/*` branch, which
closes its pull request; the next run opens a fresh one.
