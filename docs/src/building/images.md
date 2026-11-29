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

- **Whole configuration:** the document is checked like any received configuration (strict schema, capacity, the data plane's validator). If it is refused, the box starts from the factory default, and `journalctl -u sentinel-boot` says why. A refused document is never partly applied. On OpenStack, pass it as user data: `openstack server create --config-drive true --user-data appliance.toml ...`. User data is used only if it is a valid appliance document of at most 64 KiB. Anything else, such as cloud-init input (`#cloud-config`, a script, MIME) or an invalid document, is ignored with a line in the journal, and `meta_data.json` decides.
- **Metadata only:** `meta_data.json` alone gives a minimal configuration. `admin` gets the instance's public keys. The first NIC is bound to its MAC by `hw-id` and takes an address by DHCP. A `mgmt` zone admits only DHCP replies and SSH to the box. The hostname is the first label of the instance's hostname. Log in with the instance's key pair, then configure the rest.

The medium is mounted read-only (no devices, set-id or exec). Files are size-limited and never read through a symlink. The result is saved crash-safe with mode 0640 root:wheel. More than one seed medium is ambiguous, so none is read. A later boot, with or without the medium, never changes a saved configuration.

`examples/cloud-first-boot.toml` is a reachable starting point. To build a NoCloud seed:

```sh
mkfs.vfat -n CIDATA -C cidata.img 4096
mcopy -i cidata.img my-appliance.toml ::/appliance.toml
```

A box seeded offline (below) already has a configuration and never imports. An image builder can turn the import off with the NixOS option `services.velstra.importDatasource = false`. Serial-console setup of an unseeded box is not available yet.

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
