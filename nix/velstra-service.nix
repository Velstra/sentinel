# NixOS module: run the Velstra eBPF/XDP data plane as a service.
#
# The agent config is **rendered at apply time** into /run/sentinel/velstra.toml
# by `sentinel apply-boot` and by every `commit`, not baked into the generation.
# That is the appliance's model: the image is immutable and rollback-able, while
# the configuration is a document the running system reconciles to — so a firewall
# change takes effect without a rebuild, and `commit-confirm` can undo it on a
# timer. (An earlier version of this file described a build-time /etc config; the
# appliance never worked that way.)
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.velstra;
  # How long the boot verifier may take is the sum of its waits, so it stands
  # next to them.
  verifyLimitSec =
    let
      source = builtins.readFile ../src/boot_fallback.rs;
      after = lib.last (lib.splitString "const VERIFY_LIMIT_SECS: u64 = " source);
    in
    lib.toInt (lib.head (lib.splitString ";" after));
in
{
  options.services.velstra = {
    enable = lib.mkEnableOption "the Velstra eBPF/XDP data plane";

    package = lib.mkOption {
      type = lib.types.package;
      description = "The velstra agent package (the eBPF data plane).";
    };

    sentinel = lib.mkOption {
      type = lib.types.package;
      description = "The sentinel package, used to compile the appliance config.";
    };

    appliance = lib.mkOption {
      type = lib.types.path;
      description = "The declarative Sentinel appliance config (TOML or JSON).";
    };

    importDatasource = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        On a box with no saved configuration, import the first-boot
        configuration from a local NoCloud seed (`cidata`) or OpenStack
        config drive (`config-2`) before falling back to the factory default.
        Never contacts a metadata service. An image seeded offline has a
        saved configuration and never imports, whatever this says.
      '';
    };

    bootTimeoutSec = lib.mkOption {
      type = lib.types.ints.positive;
      default = 600;
      internal = true;
      description = "How long sentinel-boot may run before systemd ends it.";
    };

    interface = lib.mkOption {
      type = lib.types.str;
      example = "eth0";
      description = "Underlay/uplink interface the agent attaches the XDP hook to.";
    };
  };

  config = lib.mkIf cfg.enable {
    # Archive files contain the same API/HA/VPN credentials as appliance.toml.
    # Migrate legacy public copies independently of config parsing, and fail
    # closed before unprivileged logins or the management API can start. The
    # data volume must be mounted even when it is declared nofail.
    systemd.services.sentinel-archive-protect = {
      description = "Protect saved Sentinel configuration revisions";
      wantedBy = [ "multi-user.target" ];
      requiredBy = [ "systemd-user-sessions.service" "sshd.service" "sentinel-boot.service" "sentinel-api.service" ];
      before = [ "systemd-user-sessions.service" "sshd.service" "sentinel-boot.service" "sentinel-api.service" ];
      after = [ "systemd-tmpfiles-setup.service" ];
      unitConfig.RequiresMountsFor = [ "/var/lib/sentinel" ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        UMask = "0077";
        ExecStart = "${cfg.sentinel}/bin/sentinel protect-archives --config /var/lib/sentinel/appliance.toml";
      };
    };
    # Seed the runtime firewall config at boot: compile the **active** appliance
    # config (operator-edited /var/lib if present, else the factory default
    # baked into the image) into the writable /run path the agent reads. This is
    # the immutable-appliance model: the image is fixed; config is applied to the
    # running system. `sentinel commit` rewrites /run/sentinel/velstra.toml live
    # and reloads the agent — no rebuild.
    systemd.services.sentinel-boot = {
      description = "Seed Velstra config + hostname from the active appliance config";
      wantedBy = [ "multi-user.target" ];
      # Before networkd so the `.network` units are in place when it starts
      # (it reads /run/systemd/network on startup); before velstra so the agent
      # sees the compiled firewall config.
      before = [
        "velstra.service"
        "systemd-networkd.service"
      ];
      # `hostname` (nettools) on PATH for the live hostname apply.
      path = [ pkgs.nettools ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        # The whole boot waits for this unit: networkd by the order above, then
        # network.target, systemd-user-sessions and every getty, and with
        # multi-user.target the verdict on the boot (boot-health.nix). A
        # oneshot has no start timeout of its own, so a hang here meant no
        # login prompt, no verdict and no return to the other image, for good.
        #
        # Ten minutes is more than a slow boot takes. What may wait here has
        # its own limit: 30 s for udev, at most three times, and 60 s for each
        # of at most three validator runs (saved, last-known-good,
        # management-only), four and a half minutes in all. The rest is local
        # work: a seed document has at most 4 MiB, and there is no network yet
        # that a name or a feed could wait for. The time an operator needs for
        # the disk passphrase is the mount's, before this starts.
        #
        # It is safe to end it anywhere. Every file it saves is replaced by a
        # rename: the configuration is the old one, the whole new one, or not
        # there yet, and then the next boot seeds again. A recovery from a
        # transaction journal repeats while the journal is there. Everything
        # else it writes is on a tmpfs.
        #
        # What follows is what any failure of this unit brings: the units that
        # require it (velstra, wren, sshd, the API) do not start, zoned links
        # stay down, and boot-health.py fails the boot. A boot on trial is
        # retried and then falls back to the other image; a box already blessed
        # stays up. A configured account can sign in only if it had been
        # created, which is one of the last steps.
        TimeoutStartSec = cfg.bootTimeoutSec;
      };
      script = ''
        mkdir -p /run/sentinel /var/lib/sentinel
        # Seed the editable config from the factory default on first boot, so
        # `configure` edits the real config (not an empty draft). Atomic and
        # flushed: a plain cp left a zero-length file after a power cut
        # seconds into the first boot, and every later boot failed to parse
        # it. An empty file (that interrupted seed) is seeded again.
        # An unseeded box first imports from a local config drive or NoCloud
        # seed (`cidata`/`config-2`), if one is attached: a cloud image is
        # otherwise unreachable. Never over a saved configuration.
        ${cfg.sentinel}/bin/sentinel seed-factory \
          --factory ${cfg.appliance} \
          --config /var/lib/sentinel/appliance.toml \
          ${lib.optionalString cfg.importDatasource "--import-datasource"}
        # Set the hostname + write the agent config from the active config.
        ${cfg.sentinel}/bin/sentinel apply-boot \
          --config /var/lib/sentinel/appliance.toml \
          --out /run/sentinel/velstra.toml
        # resolved runs since sysinit.target, before this unit, so it has not
        # read the upstreams written above and asks its built-in public servers.
        # Queued, not waited for: nothing here may wait for another service.
        if [ -e /run/systemd/resolved.conf.d/10-sentinel-dns.conf ]; then
          systemctl --no-block try-restart systemd-resolved.service \
            || echo "<3>the box's own resolver does not use the configured upstreams"
        fi
      '';
    };

    # Why a first-boot seed was refused stands above the login prompts until a
    # configuration is committed (src/seed_refusal.rs), which starts this unit
    # again. It writes or removes a file in /run/issue.d and has every waiting
    # agetty draw its prompt again. It is a notice only: no getty waits for it,
    # and its failure is not the box's (`-`).
    systemd.services.sentinel-seed-notice = lib.mkIf cfg.importDatasource {
      description = "Say above the login prompt why a first-boot seed was refused";
      wantedBy = [ "multi-user.target" ];
      after = [ "sentinel-boot.service" ];
      unitConfig.RequiresMountsFor = [ "/var/lib/sentinel" ];
      serviceConfig = {
        Type = "oneshot";
        TimeoutStartSec = 30;
        ExecStart = "-${cfg.sentinel}/bin/sentinel seed-notice --config /var/lib/sentinel/appliance.toml";
      };
    };

    # Never boot dark (DP-01 class). sentinel-boot already refuses to render a
    # saved config the agent's validator rejects; a refusal only the kernel load
    # shows (a map that fills, DP-17) appears as an agent that never becomes
    # ready. This waits for it and, if it does not, applies the last-known-good
    # or a management-only policy live, and says so on the console. When the
    # agent is ready it records the booted config as the last-known-good.
    # multi-user.target (and so boot-health) is ordered after it.
    systemd.services.sentinel-boot-verify = {
      description = "Fall back to a configuration the data plane accepts";
      wantedBy = [ "multi-user.target" ];
      after = [
        "sentinel-boot.service"
        "velstra.service"
      ];
      requires = [ "sentinel-boot.service" ];
      unitConfig.RequiresMountsFor = [ "/var/lib/sentinel" ];
      onFailure = [ "sentinel-alert@%n.service" ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        TimeoutStartSec = verifyLimitSec;
        StandardError = "journal+console";
        ExecStart = "${cfg.sentinel}/bin/sentinel boot-verify --config /var/lib/sentinel/appliance.toml";
      };
    };

    # Say it once to the configured alert targets when the boot could not apply
    # the saved configuration as written. No unit failed, so OnFailure= is
    # silent. Not a oneshot: multi-user.target must not wait for the network, and
    # a notice that reaches nobody is not a failed boot (`-`).
    systemd.services.sentinel-boot-notice = {
      description = "Alert about saved settings this image could not apply";
      wantedBy = [ "multi-user.target" ];
      after = [
        "sentinel-boot.service"
        "sentinel-boot-late.service"
      ];
      unitConfig = {
        ConditionPathExists = "/run/sentinel/boot-legacy.json";
        RequiresMountsFor = [ "/var/lib/sentinel" ];
      };
      serviceConfig = {
        Type = "exec";
        ExecStart = "-${cfg.sentinel}/bin/sentinel boot-notice --config /var/lib/sentinel/appliance.toml";
      };
    };

    # Unlock the encrypted data partition before /var/lib/sentinel is mounted.
    #
    # Conditional by design: the SAME image serves plaintext and encrypted
    # installs, so `sentinel unlock` inspects the disk and does nothing on a
    # plaintext box (a no-op exit 0 — see src/unlock.rs). On an encrypted box it
    # opens the LUKS volume as /dev/mapper/data, whose LABEL=data ext4 the
    # `/var/lib/sentinel` mount then finds. The mount takes an
    # `x-systemd.requires=sentinel-unlock.service` dependency (see nix/image.nix),
    # so it is ordered after this and only runs once the volume is open.
    #
    # Passphrase-based: `sentinel unlock` prompts via systemd-ask-password, which
    # the boot-time console password agent answers. TPM2 unattended unlock is a
    # documented follow-up (the on-disk format is standard LUKS2).
    # The installer's own unlock of a target's volume must not claim the
    # LABEL=data alias this box mounts its state by (see the rule file).
    services.udev.packages = [
      (pkgs.writeTextFile {
        name = "sentinel-install-target-udev-rules";
        destination = "/lib/udev/rules.d/12-sentinel-install-target.rules";
        text = builtins.readFile ../udev/12-sentinel-install-target.rules;
      })
      # This box's own state outranks any other disk carrying LABEL=data.
      (pkgs.writeTextFile {
        name = "sentinel-state-label-udev-rules";
        destination = "/lib/udev/rules.d/61-sentinel-state-label.rules";
        text = builtins.readFile ../udev/61-sentinel-state-label.rules;
      })
    ];

    systemd.services.sentinel-unlock = {
      description = "Unlock the encrypted Sentinel data volume";
      wantedBy = [ "local-fs.target" ];
      before = [
        "local-fs.target"
        "var-lib-sentinel.mount"
      ];
      # The block devices (and any assembled RAID array) must exist first.
      after = [
        "local-fs-pre.target"
        "mdmonitor.service"
      ];
      unitConfig.DefaultDependencies = false;
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        ExecStart = "${cfg.sentinel}/bin/sentinel unlock";
      };
    };

    # The console keymap, put back after systemd has had its say.
    #
    # systemd owns the virtual console: it runs systemd-vconsole-setup at boot
    # and again from a udev rule whenever a console appears, each time writing
    # the image's keymap. A layout chosen in the installer was therefore loaded
    # and then reset, every time. Disabling NixOS's console module removed the
    # reset — and the login prompt with it, because getty never came up. So
    # order after it and follow it instead: PartOf means this runs again each
    # time vconsole-setup does, and the operator's choice has the last word.
    systemd.services.sentinel-console = {
      description = "Apply the appliance's console keyboard, locale and timezone";
      wantedBy = [ "multi-user.target" ];
      after = [
        "systemd-vconsole-setup.service"
        "sentinel-boot.service"
      ];
      partOf = [ "systemd-vconsole-setup.service" ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        ExecStart = "${cfg.sentinel}/bin/sentinel apply-console";
      };
    };

    systemd.services.velstra = {
      environment.VELSTRA_TC_BIN = "${pkgs.iproute2}/bin/tc";
      environment.VELSTRA_IP_BIN = "${pkgs.iproute2}/bin/ip";
      environment.VELSTRA_WG_BIN = "${pkgs.wireguard-tools}/bin/wg";
      description = "Velstra eBPF/XDP data plane";
      wantedBy = [ "multi-user.target" ];
      after = [
        "network-pre.target"
        "sentinel-boot.service"
      ];
      requires = [ "sentinel-boot.service" ];
      before = [ "network.target" ];
      # Every `sentinel commit` reload-or-restarts the agent to pick up the new
      # config. Those are INTENTIONAL restarts, so don't let a burst of commits
      # trip systemd's start rate limiter and lock the data plane out
      # (start-limit-hit). Restart=on-failure below still self-heals real crashes.
      startLimitIntervalSec = 0;
      # The fallback when no zoned interface has been configured yet.
      environment.VELSTRA_IFACE = cfg.interface;
      serviceConfig = {
        # The query socket (C23) is what `show flows` / `show firewall statistics`
        # read: the agent owns the eBPF maps, so it is the only process that can
        # answer what the data plane is doing. RuntimeDirectory creates (and
        # cleans up) /run/velstra for it.
        #
        # The query socket also applies validated local configuration reloads.
        # It is a privileged control interface, like the separate portal (C20)
        # and mapping (C18) sockets. The root-owned 0700 directory restricts all
        # three to the appliance's privileged management processes.
        # The uplink comes from the appliance config at runtime (sentinel writes
        # it here on every apply), not from a build-time constant: an image
        # baked with `eth0` never attached on a box whose NIC is called
        # anything else, and the firewall then simply did not run. The option
        # below stays as the fallback for a box with no zoned interface yet.
        EnvironmentFile = "-/run/sentinel/velstra.env";
        # `$VELSTRA_FLOWSPEC_ARGS` unbraced on purpose: systemd splits that
        # form into words and drops it entirely when empty, which is how A3
        # enforcement goes on and off without rebuilding the unit. The braced
        # form would pass one argument containing spaces.
        ExecStart = "${cfg.package}/bin/velstra run --iface \${VELSTRA_IFACE} --config /run/sentinel/velstra.toml --query-socket /run/velstra/query.sock --portal-socket /run/velstra/portal.sock --mapping-socket /run/velstra/mapping.sock $VELSTRA_FLOWSPEC_ARGS";
        # The compiled table is 0640, group wheel: written by root it is
        # root:wheel, written by an operator's own session <operator>:wheel.
        # The agent runs as root without CAP_DAC_OVERRIDE, so it reads the
        # second kind only through the group.
        SupplementaryGroups = [ "wheel" ];
        RuntimeDirectory = "velstra";
        RuntimeDirectoryMode = "0700";
        RuntimeDirectoryPreserve = "yes";
        Restart = "on-failure";
        RestartSec = 2;
        # Loading + attaching XDP/eBPF needs these capabilities. CAP_SYS_ADMIN is
        # broad; on kernels that accept CAP_BPF+CAP_PERFMON for XDP load it can be
        # narrowed — verify against the target kernel via the nixosTest before
        # dropping it.
        AmbientCapabilities = [
          "CAP_BPF"
          "CAP_NET_ADMIN"
          "CAP_SYS_ADMIN"
        ];
        CapabilityBoundingSet = [
          "CAP_BPF"
          "CAP_NET_ADMIN"
          "CAP_SYS_ADMIN"
        ];
        # Sandboxing. Only directives that cannot interfere with eBPF/XDP load,
        # netlink or raw packet I/O are enabled here; stronger confinement
        # (ProtectSystem=strict, RestrictAddressFamilies, SystemCallFilter) should
        # be added once validated against the datapath nixosTests, since a wrong
        # restriction silently breaks the firewall.
        NoNewPrivileges = true;
        ProtectHome = true;
        ProtectClock = true;
        RestrictRealtime = true;
        RestrictSUIDSGID = true;
        LockPersonality = true;
      };
    };
  };
}
