# Build an appliance image

<a id="building-images"></a>

Use the raw image for a UEFI virtual disk or as input to the installer. Use the ISO when you want disk selection and first-boot setup.

<a id="what-you-get"></a><a id="build-cost--caching"></a>

## Build and locate the image

```sh
nix build .#sentinel-image --out-link result-image
find -L result-image -name '*.raw' -type f
```

```mermaid
flowchart LR
  src[Source + flake.lock] --> unsigned[sentinel-image-unsigned]
  unsigned -->|development keys| signed[sentinel-image]
  signed --> vm[UEFI virtual disk]
  signed --> seed[seed-image<br/>cloud import]
  signed --> iso[sentinel-iso<br/>installer]
```

The output includes the ESP, a signed kernel image, the verified store, space for the alternate slot, and a writable data partition. `nix build .#sentinel-image-unsigned` builds the same image before any signature; see [compare the unsigned image](reproducibility.md#compare-the-unsigned-image-not-the-signed-one).

> **Warning:** Source builds sign with per-build [development keys](../architecture/secure-boot.md#choose-the-signing-identity) that are not a trust identity: their private keys sit in the builder's world-readable Nix store, so do not enroll them in firmware. Release images are re-signed outside the store with the release identity.

<a id="trying-it-in-a-vm-first"></a>

## Try it in a VM first

```sh
nix run .#vm                                         # disposable configuration session
nix build .#checks.x86_64-linux.verified-boot -L     # validate the real image and boot chain
```

> **Warning:** `nix run .#vm` (`nixosConfigurations.appliance`) is a development VM, not an appliance image. It alone logs `admin` in on the console automatically and has the KNOWN password `sentinel`, so never reuse it for a real box.

The exported modules (`nixosModules.sentinel`, `nixosModules.applianceImage`) set no password and no autologin, and the flashable image asserts at build time that it has neither. To install a persistent evaluation appliance, follow the [VM quickstart](../operations/quickstart.md).

<a id="first-boot-from-a-config-drive"></a>

## Provision the first boot from a config drive

The factory image has no administrator, no address and no SSH key. On its first boot, and only while no configuration has been saved, Sentinel imports one from a local seed medium if the cloud attached one. It never contacts a metadata service. Accepted media:

| Medium | Filesystem and label | What is read, in order |
| --- | --- | --- |
| NoCloud seed | iso9660 or vfat, `cidata` | `/appliance.toml` |
| OpenStack config drive | iso9660 or vfat, `config-2` | `/appliance.toml`; then `openstack/latest/user_data` if it is an appliance document; then the SSH keys and hostname in `openstack/latest/meta_data.json` |

- **Whole configuration:** the document is checked like any received configuration (strict schema, capacity, the data plane's validator). If it is refused, the box starts from the factory default and [says why on its console](#refused-seed). A refused document is never partly applied. On OpenStack, pass it as user data: `openstack server create --config-drive true --user-data appliance.toml ...`. User data is used only if it is a valid appliance document of at most 64 KiB. Anything else, such as cloud-init input (`#cloud-config`, a script, MIME) or an invalid document, is ignored with a line in the journal, and `meta_data.json` decides. If that does not configure the box either, the console gives the reason the user data was not used.
- **Metadata only:** `meta_data.json` alone gives a minimal configuration. `admin` gets the instance's public keys. The first NIC is bound to its MAC by `hw-id` and takes an address by DHCP. A `mgmt` zone admits only DHCP replies and SSH to the box. The hostname is the first label of the instance's hostname. Log in with the instance's key pair, then configure the rest.

The medium is mounted read-only (no devices, set-id or exec). Files are size-limited and never read through a symlink. The result is saved crash-safe with mode 0640 root:wheel. More than one seed medium is ambiguous, so none is read. A later boot, with or without the medium, never changes a saved configuration.

`examples/cloud-first-boot.toml` is a reachable starting point. To build a NoCloud seed:

```sh
mkfs.vfat -n CIDATA -C cidata.img 4096
mcopy -i cidata.img my-appliance.toml ::/appliance.toml
```

<a id="refused-seed"></a>

### When the seed is refused

A document that fails a check, is not valid TOML or cannot be read leaves the box with no address, so the reason is shown where you can read it without a network:

- above the questions of the [first-boot setup](#first-boot-console-setup) on both consoles;
- above the login prompt, where a console shows one, shortened: nobody has signed in there, so every configured value (names, addresses, URLs) reads `…`;
- in `sentinel show system`, and in the journal (`journalctl -u sentinel-boot`).

```text
The first-boot configuration found on this box was refused:
  /dev/vdb:/appliance.toml: line 14, column 8: invalid type: string, expected
  a boolean
Nothing of it was applied. A seed is read on the first boot only: correct it
and boot a fresh disk, or configure this box by hand.
```

The message names the device and file, then the first error found. It never repeats a secret: a TOML error gives the line and column instead of the line itself, and the value of any setting that can hold a key or a password reads `__redacted__`. An unknown setting in a table that can hold a secret is given by line and table, not by name, because the name may be the secret. Check a document before you use it with `sentinel config check my-appliance.toml`, which reports the same errors.

The message stays across reboots and disappears once a configuration is committed. A commit that was not saved is lost at the next boot, and the message returns with the factory default. Saving a configuration ends it for good, even if it is the factory default. A box that found no seed shows none.

A box seeded offline (below) already has a configuration and never imports. An image builder can turn the import off with the NixOS option `services.velstra.importDatasource = false`. A box with neither offers the [first-boot setup](#first-boot-console-setup) on its local consoles.

<a id="first-boot-console-setup"></a>

## Set up an unseeded box on its console

An image that boots with no seed medium and was not seeded offline has no account to log in with. Instead of a login prompt, its local consoles (the screen, `tty1`, and the serial port, `ttyS0`) show a short setup. It asks for:

1. the administrator's username (default `admin`);
2. the password, twice: at least 8 characters, not shown, the installer's rule;
3. the management interface, from a list with each NIC's MAC address and link state;
4. its address: `dhcp`, or a static address with its prefix length (`192.0.2.10/24`) and, optionally, a default gateway.

Every answer is checked when it is typed. After a review, the setup commits and saves the configuration the installer writes for the same answers:

- the administrator in a read-write group, with password login over SSH;
- the NIC bound to its MAC (`hw-id`) in zone `mgmt`, whose default action is drop;
- rules that admit SSH (TCP 22) and the web console (HTTPS, TCP 8443) to the box from `mgmt` only, and with DHCP the DHCP replies;
- the web console on port 8443 of the static address, or of every address for DHCP; the firewall, not the bind, keeps other zones out.

It then prints the URL to open, the SSH command, and the SHA-256 fingerprint of the web console's self-signed certificate. Check that the browser shows the same fingerprint before you sign in.

- **When it runs:** only while the saved configuration is still, byte for byte, the factory default the first boot copied, and that default has no account. A seeded, imported, installed or saved configuration never matches, so the setup never appears on such a box and never again once it has saved. A seed document that was refused leaves the factory default, so the setup is offered and starts with [the reason](#refused-seed).
- **Nothing happens until you confirm.** Until then nothing is written, no interface has an address and nothing is reachable. Ctrl-C at any question starts again with nothing saved. The checked configuration is committed and saved with interrupts held back; a save that fails after the commit puts the factory configuration back.
- **Two consoles, one setup:** both consoles show it. The first to confirm saves; the other stops asking, says so, and shows a login prompt. A console that closes (Ctrl-D, a serial line that drops) starts the setup again.
- **If the boot stage hangs:** `sentinel-boot`, which seeds and applies the configuration, is ended after ten minutes. No console shows anything to log in to before that, because the rest of the boot waits for it. Then the boot goes on without what needs that stage: no data plane, no routing, no SSH and no web console, and interfaces in a zone stay down. The consoles show a login prompt, or the setup if the box still has the factory default. A configured account can sign in only if the stage had already created it. An image on trial fails its health check, is retried and then falls back to the other image; an image that has passed once stays up, and a reboot tries again. The saved configuration is not damaged: a seed that was interrupted is read again at the next boot.
- **Who can use it:** anyone at the console, like any first boot. Where someone who must not administer the box can reach its serial console, seed the box (above) instead.

An image builder can turn the setup off with `services.velstra.consoleSetup.enable = false`, or choose the consoles with `services.velstra.consoleSetup.consoles` (default `[ "tty1" "ttyS0" ]`). An image whose factory default already defines an account never offers it.

<a id="seeding-a-cloud-import"></a>

## Seed a raw image for a cloud import

Where no config drive is available, write the configuration into the image instead. The first boot reads `appliance.toml` and the SSH host key from the data partition (GPT name and ext4 label `data`). Write them into a copy of the image with the pinned seeding tool:

```sh
nix run .#seed-image -- --image result-image/velstra-sentinel_1.0.0.raw \
  --config my-appliance.toml --output seeded.raw --qcow2 seeded.qcow2
```

What the tool does:

- Runs this build's own `sentinel config check`.
- Refuses a configuration with no way in (no read-write login with an SSH key or password hash, SSH disabled, or no interface) unless `--allow-unreachable` is given.
- Adds the files to the image's factory filesystem as root-owned files (the configuration and private host key mode 0600). It never modifies the input image.
- Prints the generated host key and its fingerprint (pin it in `known_hosts`); `--host-key` reuses an existing ed25519 key.

The data partition grows to fill the disk on first boot.

> **Warning:** Name only interfaces the machine has: a configured interface that is missing fails boot health. On a first boot with no other blessed image to fall back to, that failure no longer reboots. The box stays up, unblessed, and says on the console what to fix.
Interface names follow PCI slot order, so a removed or re-ordered NIC moves every later name. Bind each zoned interface with `hw-id = "<mac>"`. The boot renames a bound NIC to its configured name, for example `eth0` on a cloud that calls it `enp3s0`. The tool and `sentinel config check` warn about zoned interfaces bound by name only.

<a id="writing-the-image-to-disk"></a><a id="direct-flash-single-disk-simplest"></a><a id="guided-installer-single--raid-interactive"></a><a id="where-to-next"></a>

## Install to disk

Choose the [installer ISO](iso.md) for interactive disk and RAID selection. Installation erases the selected disks. Review the plan before committing. [Install to disk](../operations/install.md).
