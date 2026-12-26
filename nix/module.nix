# NixOS module: `programs.bydlo`. The helper is the systemd service that
# `bydlo-helper install` would create elsewhere (ADR-0004), declared instead of written to
# /etc at run time.
self:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.programs.bydlo;
  helper = "${cfg.package}/libexec/bydlo/bydlo-helper";
  # The helper takes the owner's numeric UID; resolve it at start when it is not fixed.
  owner =
    let
      uid = config.users.users.${cfg.helper.owner}.uid or null;
    in
    if uid != null then toString uid else "$(${pkgs.coreutils}/bin/id -u ${lib.escapeShellArg cfg.helper.owner})";
  start = pkgs.writeShellScript "bydlo-helper-start" ''
    exec ${helper} serve --owner "${owner}"
  '';
  # The limits of the service, shared with `bydlo-helper install`.
  limits = lib.pipe ../apps/bydlo-helper/src/service.conf [
    builtins.readFile
    (lib.splitString "\n")
    (map (builtins.match "([A-Za-z]+)=(.+)"))
    (lib.filter (match: match != null))
    (map (match: lib.nameValuePair (lib.head match) (lib.last match)))
    lib.listToAttrs
  ];
in
{
  options.programs.bydlo = {
    enable = lib.mkEnableOption "BYDLO, a VPN and proxy client";

    package = lib.mkOption {
      type = lib.types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
      defaultText = lib.literalExpression "bydlo.packages.\${system}.default";
      description = "BYDLO package with the desktop application and the helper.";
    };

    helper = {
      enable = lib.mkEnableOption ''
        the privileged helper for device mode (TUN, routes, DNS).
        Proxy mode works without it'';

      owner = lib.mkOption {
        type = lib.types.str;
        example = "alice";
        description = ''
          The one user account allowed to talk to the helper over its socket.
          Run the BYDLO interface as this user, never as root.
        '';
      };
    };
  };

  config = lib.mkIf cfg.enable (
    lib.mkMerge [
      { environment.systemPackages = [ cfg.package ]; }

      (lib.mkIf cfg.helper.enable {
        assertions = [
          {
            assertion = config.users.users ? ${cfg.helper.owner};
            message = "programs.bydlo.helper.owner: user `${cfg.helper.owner}` is not declared in users.users.";
          }
          {
            assertion = cfg.helper.owner != "root";
            message = "programs.bydlo.helper.owner must be a regular user, not root.";
          }
        ];

        # Same unit as `bydlo-helper install`: KillMode=control-group ends an engine child
        # together with a crashed helper.
        systemd.services.bydlo-helper = {
          description = "BYDLO privileged helper";
          wantedBy = [ "multi-user.target" ];
          after = [ "network.target" ];
          serviceConfig = limits // {
            ExecStart = start;
          };
        };
      })
    ]
  );
}
