# First-boot setup on the local console (src/console_setup.rs).
#
# The factory image has no administrator, no password and no address. A box
# booted from it with no seed medium used to end at a `login:` prompt nobody
# could use. This offers a short setup on the local consoles instead, while
# (and only while) the saved configuration is still the factory default the
# boot seed copied: a seeded, installed, imported or saved box never sees it.
#
# Before any getty starts, a gate unit asks once whether the box is in the
# factory state and, for each configured console that is a working terminal,
# leaves a marker in /run. A console's getty skips itself while its marker
# exists, and the console's setup unit runs only while it does: nothing else
# ever opens the console, so no getty can hang the setup up mid-question. The
# setup runs beside the boot, not in its way (Type=idle, like a getty:
# multi-user.target and the boot blessing never wait for an operator). Once
# the box is set up, here or on the other console, the marker goes and the
# getty is started. On a box that is set up no marker is ever made and every
# getty starts as it always did.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.velstra;
  setup = cfg.consoleSetup;
  command =
    name: console:
    "${cfg.sentinel}/bin/sentinel console-setup ${name} --console ${console} "
    + "--factory ${cfg.appliance} --config /var/lib/sentinel/appliance.toml";
  gate = "sentinel-console-setup-gate.service";
  # Must match console_setup::STATE_DIR and its `active-<console>` markers.
  marker = "/run/sentinel/console-setup/active-%I";
  # A getty runs unless the setup was offered on its console.
  gettyGate = {
    after = [
      gate
      "sentinel-console-setup@%i.service"
    ];
    serviceConfig.ExecCondition = "${pkgs.coreutils}/bin/test ! -e ${marker}";
  };
in
{
  options.services.velstra.consoleSetup = {
    enable = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        Offer a first-boot setup on the local consoles of a box whose saved
        configuration is still the factory default: an administrator, its
        password, and a management interface serving SSH and the web console.
        Never offered on a seeded, installed, imported or saved box.
      '';
    };
    consoles = lib.mkOption {
      type = lib.types.listOf (lib.types.strMatching "[A-Za-z0-9]+");
      # In a NixOS test VM ttyS0 belongs to the test driver: its backdoor
      # shell sends every command's stderr there, which is why nixpkgs' test
      # instrumentation keeps agetty off that line. A setup holding ttyS0 as
      # its controlling terminal hangs the line up when it exits (the box got
      # a configuration), and every later stderr write of a test command then
      # fails with EIO. Such a VM offers the setup on tty1 only, unless a
      # check asks for ttyS0 itself; a real image offers it on both.
      default = [ "tty1" ] ++ lib.optional (!(config.testing.backdoor or false)) "ttyS0";
      defaultText = lib.literalExpression ''[ "tty1" "ttyS0" ]'';
      description = ''
        The consoles the setup is offered on, as names under /dev. One that
        cannot be opened as a terminal (a serial port with no UART) is skipped.
      '';
    };
  };

  config = lib.mkIf (cfg.enable && setup.enable) {
    systemd.services.sentinel-console-setup-gate = {
      description = "Offer the Sentinel first-boot setup on the local consoles";
      wantedBy = [ "multi-user.target" ];
      after = [ "sentinel-boot.service" ];
      unitConfig.RequiresMountsFor = [ "/var/lib/sentinel" ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        ExecStart = map (command "offer") setup.consoles;
      };
    };

    systemd.services."sentinel-console-setup@" = {
      description = "Sentinel first-boot setup on %I";
      after = [
        gate
        "systemd-user-sessions.service"
        "systemd-vconsole-setup.service"
      ];
      before = [
        "getty@%i.service"
        "serial-getty@%i.service"
      ];
      unitConfig = {
        ConditionPathExists = marker;
        # A console that keeps closing restarts the setup every RestartSec;
        # it must never give up and leave the console empty.
        StartLimitIntervalSec = 0;
      };
      # Like a getty: a running setup is not restarted by an activation.
      restartIfChanged = false;
      serviceConfig = {
        Type = "idle";
        ExecStart = command "run" "%I";
        ExecStopPost = "-${command "release" "%I"}";
        StandardInput = "tty";
        StandardOutput = "tty";
        StandardError = "tty";
        TTYPath = "/dev/%I";
        TTYReset = true;
        # Whatever ended it (Ctrl-D, a line that dropped, a crash), the
        # setup comes back while the box is unset: the marker keeps the getty
        # away, so a setup that stayed down would leave the console blank.
        # It exits 0 only once the box is set up, and then it must not come
        # back: a restart is not re-checked against ConditionPathExists, and
        # would sit waiting for the console its getty now holds. The signals
        # systemd counts as clean (a hang-up above all) restart it too.
        Restart = "on-failure";
        RestartForceExitStatus = "SIGHUP SIGINT SIGTERM SIGPIPE";
        RestartSec = 2;
      };
    };
    systemd.targets.multi-user.wants = map (
      console: "sentinel-console-setup@${console}.service"
    ) setup.consoles;

    systemd.services."getty@" = gettyGate;
    systemd.services."serial-getty@" = gettyGate;
  };
}
