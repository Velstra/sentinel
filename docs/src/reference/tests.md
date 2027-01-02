# Select a verification test

<a id="test-suite-nixostests"></a><a id="also-here"></a><a id="also-here-1"></a>

```sh
# from the repository root
nix eval --json .#checks.x86_64-linux --apply builtins.attrNames   # list the current checks
nix build .#checks.x86_64-linux.quickstart -L                      # run one VM check
nix build .#checks.x86_64-linux.host-checks -L                     # run the small checks without a VM
nix build .#checks.x86_64-linux.host-checks.contract -L            # run one of them
```

```mermaid
flowchart LR
  src[Source checks<br/>cargo, npm] --> eval[Flake evaluation<br/>no VM runs]
  eval --> vm[VM check<br/>needs KVM]
  vm --> all[Full check set]
  all -.->|does not replace| final[Acceptance + SBOM/CVE<br/>of the final signed image]
```

The flake, not a count copied here, defines the suite, including fixtures whose wiring and pins are still being integrated. A fixture file or standalone receipt does not mean the published package exposes it or uses the tested cohort; a configured check is not a passing test or release certificate.

A release and a full regression run start one job per exported check, and GitHub allows 256 jobs in one matrix. `host-checks` therefore holds the small checks that need no VM, `security-floors` those that read the package versions out of the image and the ISO, and `bonds` the VM checks of bonded links, which run one after the other (`nix/host-checks.nix`; the flake lists their members), and Public CI refuses a commit whose checks no longer fit. `nix eval --json .#checks.x86_64-linux.host-checks.members` prints the members.

## Merge gates

What a pull request must show before it merges, and where the evidence is. Every gate reports on the pull request's head commit. A gate that did not run, a pending one or one that cannot find its evidence is not a pass.

| Required status | Workflow | Runs | Fails when |
| --- | --- | --- | --- |
| `rust` | Public CI | every pull request: `cargo fmt`, `check`, strict Clippy, workspace tests, host-side appliance fixture tests | any of them fails |
| `repository-history`, `input-freshness-and-image-tools`, `release-signing-controls`, `source-sbom` | Public CI | every pull request: repository and release-tooling unit tests, input freshness, the plan of the release and regression checks, synthetic signing controls, source SBOM | any of them fails |
| `Kernel verifier (6-12)`, `Kernel verifier (6-18)` | Public CI | every pull request: the exact eBPF object loads in each guest kernel (a VM on GitHub's runners) | the verifier rejects the object or the VM cannot run |
| `console-ui` | Console UI | every pull request; the npm steps run when `ui/`, `src/management.js` or the gate's own files changed, otherwise the job passes with nothing to check | `npm ci`, `typecheck`, `format:check`, `test`, `check:assets` (the committed `ui/dist` bundle that Cargo embeds is what the sources build), `build`, or the build changed or added a file |
| `appliance-evidence` | Appliance evidence | every pull request; no VM | the change touches anything outside `docs/`, `.github/`, the top-level documents (`README.md`, `CHANGELOG.md`, `LICENSE`, ...; `APPLIANCE_EXEMPT` in `scripts/merge_gates.py`) and host-only `tests/test_*.py`, and no successful `appliance/vm-regressions` status from an Appliance regressions run for exactly the head commit exists |

Public CI runs on GitHub's runners with no secrets and no VM test beyond the kernel verifier ([PR #29](https://github.com/Velstra/sentinel/pull/29) kept it a small source-check surface; release certification lives in the release pipeline). The VM checks a merge needs therefore run on demand, not on every push:

1. A maintainer reviews the change, then runs Appliance regressions for its head commit: `gh workflow run appliance-regressions.yml -f sha=<40-character head SHA>` (optional `-f scope=full`, `-f runner=<self-hosted label>`). The run executes that commit's own code, on GitHub's runners or on self-hosted ephemeral runners that hold no secrets; checks with timing bounds always stay on GitHub's runners.
2. The run posts `appliance/vm-regressions` on the commit: pending at the start, success only when every planned check passed and left a receipt naming that commit and run, failure otherwise (including a cancelled run). It keeps each check's log and receipt and an `appliance-evidence-<sha>` summary as artifacts of the run the status links to.
3. It then re-runs the pull request's newest `appliance-evidence` check. That check accepts only the newest `appliance/vm-regressions` status, and only if it is a success created by GitHub Actions that links a dispatched run of `appliance-regressions.yml` whose title names the commit; a later failed run turns the check red again. If the re-run cannot be started, re-run the check from the pull request page. A new push is a new head commit and needs its own run.

The merge scope is the release's mandatory safety floor (`REQUIRED_SAFETY_CHECKS` in `scripts/community_release.py`) plus the browser suites `console`, `console-ux` and `console-react`; `scripts/merge_gates.py` (`MERGE_CHECKS`) is the source of truth:

```sh
python3 -B -c 'import sys; sys.path.insert(0, "scripts"); import merge_gates; print(*merge_gates.MERGE_CHECKS)'
```

Only a release runs every exported check (`scope=full` does the same for one commit), together with the image build, the image CVE gate, signing, and the boot gates of the signed disk ([releases](https://github.com/Velstra/sentinel/blob/main/docs/releases.md)). Merge evidence covers the pull request's head commit, not the merge result, and not a release image.

Limits of the contract:

- The repository's branch rules decide which statuses are required; a workflow cannot. `console-ui` and `appliance-evidence` gate a merge only once they are in the required list next to the Public CI checks.
- A pull request runs its own version of the workflows and of `scripts/merge_gates.py`; review changes to them like any other gate change.
- Commit statuses are evidence by convention: anyone with write access can post one. The checks above catch mistakes and statuses from other workflows, not a forged status.
- Branch rules do not require a pull request to be up to date with its base, so the merged tree can differ from the tested head.

## Source checks

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --workspace --locked
# React console: the console-ui gate, in its order (check:assets before build)
npm --prefix ui ci
npm --prefix ui run typecheck
npm --prefix ui run format:check
npm --prefix ui test
npm --prefix ui run check:assets
npm --prefix ui run build
# Browser suites (the console Nix checks run them; console-ui does not)
tests/console/run.sh
```

The browser runner needs Node.js and Chromium and uses a temporary loopback API with `--no-apply`: it covers browser interactions and configuration writes, not the network, a deployed firewall, live packets or HA. See the [browser test instructions](https://github.com/Velstra/sentinel/blob/main/tests/console/README.md).

## List and evaluate the current Nix checks

```sh
nix eval --json .#checks.x86_64-linux --apply builtins.attrNames   # names from the current flake
nix flake check --no-build --no-write-lock-file   # evaluates only: runs no VM test, proves no image boots
```

## Run a real VM check

Needs x86_64 Linux, usable `/dev/kvm` and enough RAM for the topology:

```sh
nix build .#checks.x86_64-linux.quickstart -L
nix build .#checks.x86_64-linux.nat -L
nix build .#checks.x86_64-linux.bootfallback -L
nix flake check -L   # everything: builds images and runs many multi-VM topologies
```

Allow substantial disk, memory and time; save logs and output paths before removing artifacts.

> **Warning:** A failure, timeout, interrupted check or unexecuted check is not a pass.

| Area | Check names | Scope |
| --- | --- | --- |
| Image and installation | `verified-boot`, `secureboot`, `install`, `install-iso`, `install-boot`, `install-boot-luks`, `install-boot-raid1` | Boot integrity, installer and installed-image regressions; Secure Boot uses test keys. |
| Update and recovery | `update`, `updatechannel`, `update-release`, `update-job-observation`, `bootfallback`, `boothealth`, `boot-keep`, `missing-nic-boot`, `reboot` | Slot staging, signed release handling, boot assessment, missing-NIC factory exhaustion and console recovery. Read each fixture's scope before interpreting its result. |
| Active configuration | `commit`, `commitconfirm`, `confirm-crash`, `confirm-failed-recovery`, `cli-edge`, `confighistory`, `refresh-running`, `api` | Apply/save, actual CLI termination, failed recovery admission and explicit retry, offline editing, invalid batches/addresses/durations, stale-session admission and management reads. |
| Authentication lifecycle | `loginlifecycle`, `radius-interop`, `auth-bounds` | SSH/PAM account removal, stable identities, persistent TOTP replay, real FreeRADIUS PAP, source-bound HTTPS login limits and actual viewer/admin write authorization. |
| Management ingress | `management-ingress` | Real IPv4/IPv6 SSH and HTTPS across interfaces; explicit destination ACLs block LAN access while management and same-port forwarded traffic remain available, including after reboot. Binding an address alone is not ingress isolation. |
| Management listeners at boot | `ssh-listen-boot`, `api-listen-boot` | A saved explicit listen address that appears only after the service starts (a late DHCP lease; a static address on a zoned link held down until the data plane hooks it), across a real cold boot: SSH retries until the address is present; the API waits for it and its first start serves it. An address the box never holds is neither served nor reported active. |
| Signed metadata | `update-release` | Actual packaged CLI and disposable Ed25519 proofs: image-version floor, signed scope/expiry, replay and sequence substitution, cold-boot persistence, clock rollback and corrupt/missing trust-state refusal. The crypto fixture is deliberately not bootable and proves no slot write. |
| Packet handling | `nat`, `hairpin`, `masq`, `reject`, `rejectudp`, `egress`, `rulescope`, `v6exthdr` | Real traffic through the data plane. A NAT pass does not establish fragment or RELATED-ICMP support. |
| Netfilter comparison | `dataplane-conformance`, `icmp-related`, `tcp-reset-validation` | Matched traffic and policies against an independent nftables reference. The reset check compares socket continuity and firewall state after foreign-tuple, out-of-window, in-window nonexact, checksum-corrupt and valid resets; includes pre-guest wire captures and native challenge-ACK counters. Known differences fail CI; see [conformance scope](dataplane-support.md). |
| Firewall map occupancy | `firewall-capacity` | Real kernel occupancy versus independent `bpftool` counts, expired-slot warnings, authenticated HTTP/CLI parity and missing-agent/restart handling. This is not a connection-limit or eviction-pressure benchmark. |
| Held NAT connection pressure | `nat-capacity-pressure`, `nat-capacity-contract` | Three disposable VMs hold nonce-verified TCP flows up to 20,000; fresh map identities and hash-checked raw snapshots correlate each flow with its NAT/firewall ownership. Lost flows or missing state fail, not an expected-bug pass. Pure probe contracts are separate from the live gate. |
| Kernel fragment mechanics | `kernel-fragment-egress-{6-6,6-12,6-18}`, `kernel-fragment-combined-{6-6,6-12,6-18}` | Isolated reassembly/refragmentation and ingress-domain isolation on three real kernels. These do not execute Sentinel NAT, policy or HA and cannot clear a failing product differential. |
| TCX fragment dispatch | `kernel-fragment-tcx-{6-6,6-12,6-18}` | Actual pinned-Aya attachment and legacy-chain dispatch; deliberately reproduces bypass from PASS and stale readiness after chain loss. Passing hazard controls are not production loader safety or NAT qualification. |
| Guarded ingress handoff | `kernel-fragment-handoff-{6-6,6-12,6-18}` | Reserved-flow reassembly, one-use bounded tickets and original ingress routing context; chain deletion and ticket exhaustion must drop. Does not execute Sentinel NAT/policy or solve ordinary unfragmented admission. |
| Immutable update admission during recovery | `ota-confirmation` | Real EFI/verity boot and transient confirmation/recovery units, including actual partial restore failure. CLI/API Check must be refused before jobs/network traffic; exact retry restores availability. Uses disposable test identities, not production keys; does not certify Stage/CAS. |
| Boot and console write admission | `confirm-special-entrypoints`, `confirm-boot-journal`, `confirm-boot-late` | Failed recovery and live HTTPS transactions block replay; automatic console/network refresh preserves active intent. Includes actual CAKE bandwidth and reboot recovery, not every subsystem or a shared CLI/API journal. |
| Periodic firewall recovery admission | `confirm-refresh` | Real failed rollback and queued recovery cannot replay trial policy over a restored firewall. Fresh TCP traffic and compiled/intent state are checked; normal, armed CLI and ready HTTPS trials retain legitimate refresh. |
| Confirmation diagnostics | `confirm-diagnostics` | Missing timers are silent, genuine stop failures remain visible, and a refused cancellation cannot confirm a live trial. Checks actual PID-1 protection and unchanged intent. |
| Local read-only observation | `observe-readonly` | Six exact SSH/sudo capabilities, protected data redaction, live BGP/NAT and API parity, privilege denials, account revocation and honest daemon failure. Not unrestricted CLI access. |
| API observation error privacy | `api-show-disclosure` | Actual packaged binary and loopback HTTP: malformed private history cannot leak unknown historical secrets to account users or narrowed machine requests. Retains HTTP errors and valid-read redaction. |
| Routing | `bgp`, `bgp-static-reload`, `ospf`, `ospfinterop`, `bfd`, `vrrp`, `staticimport` | Adjacencies, preserved BGP sockets during static-route edits, a third-party OSPFv2 peer and route recovery; not comprehensive protocol certification. |
| Uplink without carrier | `uplink-carrier-loss` | One of two uplinks loses its carrier in the hypervisor while its interface stays up: static IPv4, static IPv6 and BGP routes over the other uplink, a route commit, a commit that restarts the routing daemon, a new route over the dead uplink that waits for the cable and is named, a restart of the daemon and a cold boot without the cable, and recovery once it is back. Plain Ethernet ports only, no VLAN or bond. |
| Link made anew | `ospf-device-replaced` | A commit that changes the id of a VLAN deletes the link and makes it again under its name: OSPF and OSPFv3 find their neighbours again without a restart of the routing daemon, also after a commit that fails afterwards and makes the link anew on its way back. |
| Late link | `late-links`, `late-links-ha`, `late-links-vrrp` | A link without a carrier while the box boots, one that is held until the firewall filters it, an interface that does not exist until later, and a PPPoE line with a zone that dials in anew, also again and again: OSPF comes up on them, and on the other links meanwhile, without a restart of the routing daemon. On an HA pair, with a witness and with plain VRRP: the virtual address stays where it is when such a link comes up on either member or on both. |
| HA and synchronization | `ha-pair`, `ha-two-node`, `ha-failover`, `ha-two-node-flow`, `configsync` | Pairing, policy/state synchronization and selected failure cases. HA remains experimental. |
| Nonpreempting HA rejoin | `ha-rejoin`, `ha-rejoin-contract` | Five disposable VMs with a continuously healthy witness and clean config-sync outboxes. Continuous existing/fresh TCP traffic, real VIP SNAT and incumbent role/deadline/NAT observations span the returning member's entire boot. Hard-failover losses are recorded separately; this is not witness-loss, queued-policy replay or final-image certification. |
| Browser | `console`, `console-ux` | Browser interactions against a test API; complements the live packet checks. |
| Compiler/agent boundary | `contract` | Compiled configuration is accepted by the pinned Fabric loader. |

Other protocol checks are development coverage, not support for every option, peer or failure mode ([routing status](../handbook/routing.md#qualification-status), [dataplane support](dataplane-support.md)).

## Release evidence

Record per release check: exact Git revisions, input lockfile, eBPF object hash, image SHA-256, command, result and retained output. The evidence classes above are not interchangeable; never reuse a result from another source cohort.

[Merge gates](#merge-gates) lists what runs for a pull request; the scheduled Public CI run does not run the VM suite.

## Kernel verifier compatibility

Host Rust tests cannot verify eBPF; the exact object must load into each target kernel in a privileged VM, and an unexecuted lane is not support ([dataplane matrix](dataplane-support.md)).

## Additional fixture catalog

Jump to: [Boot](#image--boot-integrity) · [Config](#config-lifecycle--management) · [Firewall](#firewall-ebpf-data-plane) · [NAT](#nat) · [Routing](#routing-wren-control-plane) · [L2](#interfaces--l2) · [Addressing](#address--name-services) · [WAN](#wan--shaping) · [VPN](#vpn) · [Services](#services)

A task lookup, not a passing-results ledger; the fixture source is authoritative. Rendering, adjacency and replication checks alone do not prove service interoperability or failover; experimental-feature limits apply.

## Image & boot integrity

| Check | Intended fixture scope |
|---|---|
| `verified-boot` | dm-verity store mounts, the UKI boots, a clean boot is **blessed** |
| `secureboot` | boots under **enforcing** Secure Boot |
| `install` | single-disk **and** RAID1 installs check partition and filesystem layout; actual installed-disk boot needs the install-boot fixtures |
| `install-iso` | installer ISO structure and bundled-image installation; not a substitute for booting the installed disk |
| `update` | an A/B update writes + re-types slot B; a counted next-boot entry is selected |
| `updatechannel` | the **crypto gate** in front of the slot writer rejects an unsigned update |
| `reboot` | a **genuine** `machine.reboot()` brings the whole running config back, not just the files |

## Config lifecycle & management

| Check | Intended fixture scope |
|---|---|
| `commit` | `commit` applies hostname/zone/address live; `save` persists across reboot |
| `commitconfirm` | a timed commit auto-reverts unless `confirm`ed — the safety net for editing a firewall over its own link |
| `confighistory` | every `save` archives a revision, `show system commit` lists them, `rollback <N>` restores one |
| `configsync` | a commit on the primary pushes the running config to the backup's API, which applies **and** persists it |
| `api` | CLI/API management operations against the appliance backend. |
| `console` | Browser validation of management operations, staged changes and their outcomes. |
| `contract` | the compiled agent config keeps the shape the data plane reads |
| `shipped` | what the image actually carries |
| `wizard` | the installer's click-through, answered end to end |

## Firewall (eBPF data plane)

| Check | Intended fixture scope |
|---|---|
| `reject` | a rejected TCP port answers with a **RST**, not a silent drop |
| `rejectudp` | a rejected UDP port answers with **ICMP port-unreachable** |
| `log` | per-rule logging fires for a logged drop and a logged pass, and stays quiet otherwise |
| `srcfilter` | a rule's `source` CIDR matches the intended client and only that one |
| `nat` | Packet translations and stateful reverse-path handling. |
| `fwgroups` | address and port groups expand at compile time to the full sources × ports product |
| `fwdomain` | Resolves domain-group membership for firewall matching. |
| `fwschedule` | a rule with a weekly schedule is in the data plane **only** inside its window, in the configured time zone: after a boot nobody follows with a commit, when the window ends, and when the clock is set during the boot or later |
| `v6exthdr` | IPv6 extension headers do not bypass a rule — the chain is walked to the real protocol |
| `icmptype` | Matches ICMP and ICMPv6 rules by message type. |
| `rulescope` | Scopes rules by ingress interface within a zone. |
| `evpn` | Exchanges tenant reachability across peer routing sessions. |
| `macgroup` | Selects configured groups of link-layer addresses. |
| `egress` | Applies the policy in the intended egress direction. |
| `srcprefix` | every source-prefix **length** matches, not just the convenient ones |
| `v6rules` | a rule scoped to IPv6 lands in its own trie and does not open the v4 one |
| `blocklist-direction` | a zone blocklist refuses what a listed address starts, both families, while the LAN still reaches it and gets its answers |

## NAT

| Check | Intended fixture scope |
|---|---|
| `nat` | Packet translations and stateful reverse-path handling. |
| `synproxy` | Exercises the configured SYN proxy with a real connection, and that a LAN client's outbound SYN to the protected port is not proxied, and a server that speaks first answers through the proxy. |
| `synproxy-edge` | SYN proxy on a deny-by-default masquerading edge box: a port-forward that remaps its port, servers that speak first (routed and port-forwarded), and `syn-protect` surviving save, an unrelated commit and a reboot |
| `synproxy-churn` | SYN-proxy records end with their connections: idle routed and port-changing-forward connections survive more short ones (FIN and reset closes) than the table holds, the table drains, and blind forged SYN, FIN and reset packets end no live connection |
| `masq` | masquerade SNATs a private LAN client out of the WAN address |
| `nat-cps` | 2 x 20,000 new masqueraded connections at 1,000/s, all completed; the second round meets the port bindings of the first. Every packet the firewall refuses must belong to a connection one end had reset, also where that reset was lost behind the firewall. An overloaded attempt is repeated, at most twice, but a fault of the firewall in it fails at once; a host that stays overloaded gives no verdict and fails. Before each release, run it at 2,000/s by hand on a machine with 16 cores: `nix build .#checks.x86_64-linux.nat-cps.full-rate -L`. |
| `hairpin` | an internal client reaches a port-forwarded service via the box's **own** public IP |
| `npt66` | stateless, checksum-neutral IPv6 prefix translation (RFC 6296) |
| `v6-mss-npt-related` | an IPv6 SYN is MSS-clamped like IPv4; a Packet Too Big behind NPTv6, or quoting an extension header, reaches the inside host's socket; the inside host's port-unreachable names its external address |
| `nat64` | an IPv6-only client reaches an IPv4-only server through the box, DNS64 included |
| `conntracksync` | checks replicated conntrack state; use the causal HA flow fixtures to prove actual connection continuity |

## Routing (Wren control plane)

| Check | Intended fixture scope |
|---|---|
| `bgp` | two appliances peer eBGP and each learns the other's network |
| `policy` | a VyOS-style route-map filters and rewrites what BGP exports |
| `ospf` | an OSPFv2 point-to-point adjacency; each side learns the other's redistributed network |
| `ospf3` | the same over IPv6 (OSPFv3, RFC 5340) |
| `rip` | RIPv2 — a distance-vector paradigm alongside BGP's path-vector and OSPF's link-state |
| `ripng` | RIPng (RFC 2080), the IPv6 sibling |
| `babel` | Babel (RFC 8966) over IPv6 |
| `isis` | IS-IS (ISO 10589 + RFC 1195) — a link-state IGP running directly over L2 |
| `isisauth` | Verifies IS-IS authentication between neighbors. |
| `bfd` | BFD (RFC 5880) under BGP detects a path failure fast; in a zone that drops by default it needs a rule, and the lines the commit prints admit the neighbour and nobody else |
| `vrrp` | two boxes share a virtual IP; the higher priority owns it and hands it over on loss |
| `staticv6` | static routes are dual-stack — a v6 prefix reaches the kernel IPv6 FIB |
| `multiwan` | health-checked uplink failover plus policy routing across two upstreams |
| `multiwan-boot` | the default route after a cold boot with one DHCP and one static uplink: every cable in, either one out, none until later; and after it was removed by hand |
| `multiwan-static` | a static default route beside multi-WAN: an uplink whose check fails with the cable in stays out of use for a minute, a third gateway takes over only when both uplinks are gone, and the static route is back in its place without multi-WAN |
| `routingimport` | Checks route import policy against received prefixes. |
| `ospfinterop` | Establishes an OSPF adjacency with the test peer and checks exchanged routes. |

## Interfaces & L2

| Check | Intended fixture scope |
|---|---|
| `l2` | a bridge and a bond, synthesised on the same networkd render path as VLANs |
| `bonds.bond-member-loss` | active-backup and LACP bonds without carrier-check settings notice a member that lost its cable |
| `bonds.bond-hold`, `bonds.bond-hold-active-backup`, `bonds.bond-hold-lacp` | a bond with a zone lets nothing in until the firewall holds it: at boot, when a commit creates it or makes it anew, without the agent, and without nftables |
| `bonds.bond-off` | a disabled bond, bridge, VLAN and card let nothing in, after the commit and after a boot; a bond that waits is closed until it is deleted; a card that leaves its bond works on its own; ARP monitoring and LLDP work on the members; without nftables a commit that needs the table is refused, and going back leaves a bond without members |
| `bonds.ha-bond` | an HA pair whose WAN is a bond with a zone: both agents start, the shared addresses move to the standby and back, and the bond of a member that boots lets nothing in until the firewall holds it |
| `c14` | MACVLAN and QinQ, the two remaining networkd-rendered L2 types |
| `macsec` | 802.1AE link encryption comes up from a pre-shared key |
| `l2tp` | a static L2TPv3 Ethernet pseudowire over the underlay |
| `tunnel` | kernel GRE tunnels between two appliances |
| `linkopts` | per-interface MTU (jumbo frames / PPPoE) and MAC cloning reach the link |
| `linkbehaviour` | per-link forwarding, ARP and DHCP-client identity reach the kernel, and a mirror carries traffic |
| `agent-restart` | restarting or killing the agent neither stops traffic nor lets refused traffic in, also on a link whose name has a dot |
| `commit-hooks` | a commit fails and is undone when a link with a zone is up and not filtered; a bond member is down before it leaves; a VLAN zone that a bond cannot enforce, because of its mode or the card of a member, is refused at the commit and named after a boot |
| `carriers` | a trunk port and a bridge without a zone let no IPv6 in without a VLAN tag, neither to the box nor through it: from the boot on, after the port came back and after commits; with an address the port has IPv6 |
| `vlan-strip` | on an emulated card that takes VLAN tags off, the zone of a VLAN judges its traffic and not the zone of the parent, and a connection from the LAN into the VLAN works: after the commit that adds the VLAN, after the card came back and after a boot |
| `vlan-strip-bond` | the same with the zone on a bond, for its members and for one that joins later |
| `vlan-priority-tags` | a tag with VLAN id 0 changes nothing for TCP over IPv4: the zone of the interface judges the packet behind it, to the firewall on a plain card, one that takes tags off, a VLAN and its parent, a bond and a bridge, and through it from the plain card |
| `virtio-buffers` | on virtio cards whose host offers no mergeable receive buffers, the zone judges the traffic of the card, of a VLAN on it and of a bond that such a card joins: at the first boot, after it joined, and after a reboot |
| `vti` | Brings up a route-based IPsec/VTI path. |
| `wireless` | Verifies wireless configuration rendering; test radio behavior with actual hardware. |
| `wwan` | Verifies modem configuration rendering; carrier and hardware behavior require a modem. |
| `dualstack` | one interface carries an independent static IPv4 **and** IPv6 address |

## Address & name services

| Check | Intended fixture scope |
|---|---|
| `dhcp` | the built-in DHCP server leases to a LAN client |
| `dhcp6` | stateful DHCPv6 leases — the stateful sibling of `ra` |
| `ra` | IPv6 Router Advertisements give a client a SLAAC address |
| `dhcp6pd` | DHCPv6-PD requests a delegated prefix upstream (the German-ISP WAN v6 model) |
| `dhcprelay` | Exercises DHCP relay across client and server segments. |
| `dhcprelay6` | the IPv6 sibling of the relay |
| `dns` | the DNS forwarder resolves for the LAN against an authoritative upstream |
| `ntp` | the box serves time to the LAN from an upstream source |
| `mdns` | the mDNS reflector bridges discovery between two segments |
| `dyndns` | the dyndns2 client updates a provider when the WAN address changes |

## WAN & shaping

| Check | Intended fixture scope |
|---|---|
| `pppoe` | a PPPoE session against a real concentrator, plus MSS clamping |
| `pppoe-reconnect` | twenty reconnects of a PPPoE session, more while the data plane reloads and restarts, while it does not hook the link and while it is stopped: a line with a zone logs in and comes up only when the firewall is active on it, is not dialled while the firewall does not run or a script of its is missing, and waits longer after every try, one without a zone comes up at once; a reconnect raises no other link |
| `radio-hold` | a Wi-Fi link with a zone, as an access point and as a station on simulated radios, lets no packet in that no rule accepts: after the boot, when the card returns while the firewall is stopped, and after a new network name; a restart of the firewall does not drop the link, and a disabled radio is off; OSPF uses such a link again when it is ready |
| `qos` | a CAKE shaper is live in the kernel at the configured bandwidth |

## VPN

| Check | Intended fixture scope |
|---|---|
| `wireguard` | a WireGuard interface and tunnel render to a `Kind=wireguard` netdev with a 0640 key |
| `ipsec` | an IKEv2 site-to-site tunnel establishes and carries traffic between protected subnets |
| `openconnect` | a road-warrior client dials in and reaches a host behind the box |
| `vpn-identity` | a user group admits a member on connect and revokes on disconnect without a commit, never passes a reused address to the next user, and recovers after missed events, occtl failure and restarts |
| `session-zones` | clients of the OpenConnect server and subscribers of the PPPoE server reach what their zone accepts and nothing else: counters behind and on the appliance see no refused packet from the first one of a session on, with a second session, with a link name that is used again and over a restart of the firewall; no session starts while the firewall does not run or beyond the limit; without a zone the default action holds |
| `vpn-worker` | the process a VPN client talks to runs as a user of its own, with no capability and a system call filter, and cannot read the password hashes or the key; logins and traffic over TLS and DTLS work with it, also after a reload, a restart, a crash of the server and right after a boot; a cookie value that is too long gets an answer and disturbs no session |

## Services

| Check | Intended fixture scope |
|---|---|
| `ssh` | `set services ssh` tunes the daemon; `set system login` creates real accounts and keys |
| `snmp` | a read-only v2c poll answers, and the rendered config stays 0640 |
| `lldp` | LLDP neighbours are discovered between two boxes (the daemon is off by default) |
| `pki` | a local CA and a leaf signed by it land under `/var/lib/sentinel/pki` with the right modes |
| `reverseproxy` | TLS terminates on :443 with an on-box leaf and load-balances to a backend |
| `geoip` | Checks country-prefix policy using the test database. |
| `acme` | Issues and installs a certificate in the test environment. |
| `bcastrelay` | Relays the selected UDP broadcast service across configured interfaces. |
| `syslog` | Delivers appliance log records to a remote collector. |
| `alerts` | Delivers a notification when a monitored unit fails. |
| `spoofing` | Compares accepted and rejected sources under source-validation modes. |
| `ids` | Observes the configured detector emitting an event for test traffic. |
| `portal` | Tests guest admission and expiry against the dataplane. |
| `portmap` | Verifies a client mapping against the agent’s live NAT-PMP table. |
