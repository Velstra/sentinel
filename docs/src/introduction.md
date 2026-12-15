# Sentinel operator guide

<a id="velstra-sentinel"></a><a id="what-makes-it-an-appliance"></a><a id="where-to-start"></a><a id="license"></a>

Sentinel is a firewall and router for x86-64 UEFI systems. Fabric applies packet policy, Wren exchanges routes, and Sentinel turns one appliance configuration into both. Operators make live changes from the CLI or web console. System software arrives as a separate A/B image.

| What do you want to verify? | Start here | What to look for |
|---|---|---|
| Try the appliance on a workstation | [Start a VM](operations/quickstart.md) | Log in and inspect both interfaces. |
| Change a remote firewall safely | [Apply a change remotely](operations/configure.md) | An unconfirmed change returns to the saved configuration. |
| Find the rule that decides a packet | [Trace a packet](handbook/firewall.md#asking-before-you-send-packet-trace) | Follow NAT, the configured route and the matching rule before sending traffic. |
| Choose how an HA pair elects a primary | [Compare the two HA modes](operations/high-availability.md) | Verify the active member and how each mode handles a partition. |
| Review an image before rollout | [Stage an update](operations/update.md) | Verify the offer and distinguish a staged image from a successful boot. |

## How the parts fit

```mermaid
flowchart LR
  op([Operator]) -->|CLI / web console| sentinel[Sentinel<br/>config + commit]
  sentinel -->|packet policy| fabric[Fabric agent<br/>eBPF/XDP data plane]
  sentinel -->|routing config| wren[Wren<br/>routing daemon]
  wren -->|routes| kernel[(Kernel FIB)]
  fabric -->|forward / drop| nic{{NICs}}
  image[[Signed A/B image]] -.->|update| sentinel
```

## First look on an appliance

```sh
sentinel show version
sentinel show interfaces
sentinel show ip route
```

Use the [configuration cookbook](handbook/cli.md) for the next change. The [test catalog](reference/tests.md) identifies which checks exercise the CLI, a development VM or a booted image. This manual tracks the repository’s main branch; match the source revision to your release when evaluating a build.

## Release status

Each release has its own release notes, listed newest first at the top of the contents; `sentinel show version` names the release a box runs. Before upgrading, read the notes of every release after that one, up to the one you install. HA and extended routing features remain experimental; consult the [HA safety guide](handbook/ha.md), [routing qualification status](handbook/routing.md#qualification-status) and [dataplane support matrix](reference/dataplane-support.md). Source-build signing keys are demonstration identities. Source tests cannot replace acceptance and SBOM/CVE review of the final signed image.

The source license is AGPL-3.0. Contributions are accepted under the same license with a Developer Certificate of Origin sign-off, not a CLA; see [CONTRIBUTING.md](https://github.com/Velstra/sentinel/blob/main/CONTRIBUTING.md) and the [redistribution notices](building/notices.md).
