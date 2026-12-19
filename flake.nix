# SPDX-FileCopyrightText: 2026 Brice Arnould
#
# SPDX-License-Identifier: MIT OR Apache-2.0

{
  description = "Display-Follows-Keyboard coordination daemon and client";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs =
    { self, nixpkgs }:
    let
      lib = nixpkgs.lib;
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAll = lib.genAttrs systems;
      pkgsFor = system: import nixpkgs { inherit system; };

      shortRev = self.shortRev or "dirty";

      mkPackage =
        pkgs:
        pkgs.buildGoModule {
          pname = "soft-kvm";
          version = "0-unstable-${shortRev}";

          # Exclude Markdown and dev/CI files from the Go build input (matching
          # unstable.yml/stable.yml); shortRev still rebuilds on new commits.
          src = lib.fileset.toSource {
            root = ./.;
            fileset = lib.fileset.unions [
              (lib.fileset.fileFilter (file: file.hasExt "go") ./.)
              ./go.mod
              ./go.sum
              ./units
              ./deploy
            ];
          };

          vendorHash = "sha256-CPpc84DsVrjcqRId0em5nBchTma522brGW3zUuUtJ2w=";

          env.CGO_ENABLED = 0;

          ldflags = [
            "-s"
            "-w"
            "-X main.commit=${shortRev}"
            "-X main.managedBy=nix"
          ];

          meta = {
            description = "Display-Follows-Keyboard coordination daemon and client";
            homepage = "https://github.com/unbrice/soft-kvm";
            license = with lib.licenses; [
              mit
              asl20
            ];
            mainProgram = "soft-kvm";
            platforms = lib.platforms.linux;
          };
        };
    in
    {
      packages = forAll (system: {
        default = mkPackage (pkgsFor system);
      });

      apps = forAll (system: {
        default = {
          type = "app";
          program = lib.getExe self.packages.${system}.default;
          meta = self.packages.${system}.default.meta;
        };
      });

      nixosModules.default =
        {
          config,
          lib,
          pkgs,
          utils,
          ...
        }:
        let
          serveCfg = config.services.soft-kvm.serve;
          connectCfg = config.services.soft-kvm.connect;
          defaultPackage = mkPackage pkgs;
          defaultPackageText = lib.literalMD "`soft-kvm` built from the `soft-kvm` flake with the system's `pkgs`";

          serveListenAddr =
            if serveCfg.listenAddress == "" then
              toString serveCfg.port
            else
              "${serveCfg.listenAddress}:${toString serveCfg.port}";

          serveNoAdvertise = lib.any (
            arg:
            lib.elem arg [
              "--no-advertise"
              "-no-advertise"
              "--no-advertise=true"
              "-no-advertise=true"
            ]
          ) serveCfg.extraArgs;

          # Wrap the connect unit's binary with ddcutil appended to PATH so DDC
          # writes work regardless of the user manager's session PATH, without
          # re-enabling NixOS's restrictive default unit PATH.
          connectPkg =
            if connectCfg.enableDDC then
              let
                binName = connectCfg.package.meta.mainProgram or "soft-kvm";
              in
              pkgs.symlinkJoin {
                name = "${connectCfg.package.pname or "soft-kvm"}-wrapped";
                paths = [ connectCfg.package ];
                nativeBuildInputs = [ pkgs.makeWrapper ];
                postBuild = ''
                  wrapProgram "$out/bin/${binName}" \
                    --suffix PATH : ${lib.escapeShellArg (lib.makeBinPath [ pkgs.ddcutil ])}
                '';
                meta.mainProgram = binName;
              }
            else
              connectCfg.package;
        in
        {
          options.services.soft-kvm = {
            serve = {
              enable = lib.mkEnableOption "soft-kvm coordinator daemon (`soft-kvm serve`)";

              package = lib.mkOption {
                type = lib.types.package;
                default = defaultPackage;
                defaultText = defaultPackageText;
                description = "The soft-kvm package to use for the coordinator service.";
              };

              port = lib.mkOption {
                type = lib.types.port;
                default = 14873;
                description = "TCP port the coordinator listens on.";
              };

              listenAddress = lib.mkOption {
                type = lib.types.str;
                default = "";
                example = "192.168.1.10";
                description = ''
                  Optional IP address to bind the coordinator to. Leave empty to
                  bind all interfaces on `port`.
                '';
              };

              tokenFile = lib.mkOption {
                type = lib.types.either lib.types.path lib.types.str;
                example = "/run/secrets/soft-kvm-token";
                description = ''
                  Path to a file containing the raw shared secret (the value of
                  `SOFTKVM_TOKEN`, not a `KEY=VALUE` env file). Loaded via
                  systemd `LoadCredential` (`SOFTKVM_TOKEN_FILE=%d/token`), so
                  it can stay root-owned (`0400 root:root`), e.g. from sops-nix
                  or agenix.
                '';
              };

              extraArgs = lib.mkOption {
                type = lib.types.listOf lib.types.str;
                default = [ ];
                example = [ "--no-advertise" ];
                description = ''
                  Additional flags passed to `soft-kvm serve` before the
                  positional listen address.
                '';
              };

              openFirewall = lib.mkOption {
                type = lib.types.bool;
                default = false;
                description = ''
                  Whether to open TCP `port` and (unless `--no-advertise` is
                  present in `extraArgs`) UDP 5353 for mDNS in the firewall.
                '';
              };
            };

            connect = {
              enable = lib.mkEnableOption "soft-kvm per-host agent (`soft-kvm connect`)";

              package = lib.mkOption {
                type = lib.types.package;
                default = defaultPackage;
                defaultText = defaultPackageText;
                description = "The soft-kvm package to use for the agent service.";
              };

              tokenFile = lib.mkOption {
                type = lib.types.either lib.types.path lib.types.str;
                example = "/run/secrets/soft-kvm-token";
                description = ''
                  Absolute path to a file containing the raw shared secret (the
                  value of `SOFTKVM_TOKEN`, not a `KEY=VALUE` env file). Because
                  the agent runs as a `systemd --user` service (not PID 1), this
                  file cannot be `0400 root:root` — it must be readable by the
                  user running the agent (e.g. `sops.secrets.<name>.owner = "<user>"`
                  or `age.secrets.<name>.owner = "<user>"`).
                '';
              };

              user = lib.mkOption {
                type = lib.types.nullOr lib.types.str;
                default = null;
                example = "alice";
                description = ''
                  Optional username to restrict the user service to via
                  `ConditionUser=`. Even when unset, `ExecCondition` skips
                  users (such as display manager greeters like `gdm`) that
                  cannot read `tokenFile` cleanly without restart loops.
                '';
              };

              extraArgs = lib.mkOption {
                type = lib.types.listOf lib.types.str;
                default = [ ];
                example = [
                  "--trigger"
                  "keyboard"
                  "--declare-hid"
                  "keyboard 046d:c548:1"
                  "--declare-screen"
                  ''"LG 4K" dp1 lg''
                  "-A"
                  "take-screen"
                ];
                description = ''
                  Arguments passed to `soft-kvm connect` (as suggested by
                  `soft-kvm detect`).
                '';
              };

              enableDDC = lib.mkOption {
                type = lib.types.bool;
                default = true;
                description = ''
                  Enable I2C (`hardware.i2c.enable`) and provide `ddcutil` for DDC/CI
                  writes. Add the agent user to the `i2c` group
                  (`users.users.<name>.extraGroups = [ "i2c" ]`).
                '';
              };

              enableHIDUdev = lib.mkOption {
                type = lib.types.bool;
                default = true;
                description = ''
                  Install `pkgs.logitech-udev-rules` for unprivileged HID++ access
                  (`uaccess` applies to active local login seats).
                '';
              };

              openFirewall = lib.mkOption {
                type = lib.types.bool;
                default = false;
                description = ''
                  Whether to open UDP 5353 in the firewall for mDNS coordinator
                  discovery.
                '';
              };
            };
          };

          config = lib.mkMerge [
            (lib.mkIf (serveCfg.enable || connectCfg.enable) {
              environment.systemPackages =
                lib.optional serveCfg.enable serveCfg.package
                ++ lib.optional (
                  connectCfg.enable && (!serveCfg.enable || connectCfg.package.outPath != serveCfg.package.outPath)
                ) connectCfg.package;
            })

            (lib.mkIf serveCfg.enable {
              systemd.services.soft-kvm-serve = {
                description = "soft-kvm coordinator";
                documentation = [ "https://github.com/unbrice/soft-kvm" ];
                after = [ "network-online.target" ];
                wants = [ "network-online.target" ];
                wantedBy = [ "multi-user.target" ];

                serviceConfig = {
                  Type = "simple";
                  LoadCredential = [ "token:${toString serveCfg.tokenFile}" ];
                  # Drop any inherited SOFTKVM_TOKEN; setting both env vars is refused.
                  UnsetEnvironment = [ "SOFTKVM_TOKEN" ];
                  Environment = [ "SOFTKVM_TOKEN_FILE=%d/token" ];
                  # Place extraArgs before the positional listen address: serve
                  # strictly rejects flags after [IP:]PORT.
                  ExecStart = utils.escapeSystemdExecArgs (
                    [
                      (lib.getExe serveCfg.package)
                      "serve"
                    ]
                    ++ serveCfg.extraArgs
                    ++ [ serveListenAddr ]
                  );
                  Restart = "always";
                  RestartSec = "5s";

                  StateDirectory = "soft-kvm";

                  DynamicUser = true;
                  NoNewPrivileges = true;
                  CapabilityBoundingSet = "";

                  ProtectSystem = "strict";
                  ProtectHome = true;
                  PrivateTmp = true;
                };
              };

              networking.firewall = lib.mkIf serveCfg.openFirewall {
                allowedTCPPorts = [ serveCfg.port ];
                allowedUDPPorts = lib.optionals (!serveNoAdvertise) [ 5353 ];
              };
            })

            (lib.mkIf connectCfg.enable {
              hardware.i2c.enable = lib.mkIf connectCfg.enableDDC true;

              environment.systemPackages = lib.optionals connectCfg.enableDDC [ pkgs.ddcutil ];

              services.udev.packages = lib.optionals connectCfg.enableHIDUdev [ pkgs.logitech-udev-rules ];

              systemd.user.services.soft-kvm = {
                description = "soft-kvm agent (Display-Follows-Keyboard)";
                documentation = [ "https://github.com/unbrice/soft-kvm" ];
                wantedBy = [ "default.target" ];
                # Keep the user manager's inherited PATH instead of replacing it
                # with NixOS's minimal coreutils-only default PATH, which would
                # break sh, notify-send, and user -A/-D commands.
                enableDefaultPath = false;

                unitConfig = {
                  ConditionUser = lib.mkIf (connectCfg.user != null) connectCfg.user;
                };

                serviceConfig = {
                  Type = "simple";
                  # Skip cleanly (0 restarts under Restart=always) for sessions
                  # like display-manager greeters that cannot read tokenFile.
                  ExecCondition = utils.escapeSystemdExecArgs [
                    "${pkgs.coreutils}/bin/test"
                    "-r"
                    (toString connectCfg.tokenFile)
                  ];
                  # Drop any leftover SOFTKVM_TOKEN in the user manager
                  # environment; setting both env vars is refused.
                  UnsetEnvironment = [ "SOFTKVM_TOKEN" ];
                  Environment = [ "SOFTKVM_TOKEN_FILE=${toString connectCfg.tokenFile}" ];
                  ExecStart = utils.escapeSystemdExecArgs (
                    [
                      (lib.getExe connectPkg)
                      "connect"
                    ]
                    ++ connectCfg.extraArgs
                  );
                  Restart = "always";
                  RestartSec = "5s";
                };
              };

              networking.firewall = lib.mkIf connectCfg.openFirewall {
                allowedUDPPorts = [ 5353 ];
              };
            })
          ];
        };

      checks = forAll (
        system:
        let
          pkgs = pkgsFor system;
          evalConfig =
            extraModule:
            lib.nixosSystem {
              inherit system;
              modules = [
                self.nixosModules.default
                { system.stateVersion = lib.trivial.release; }
                extraModule
              ];
            };

          hasPkg = pkg: list: lib.any (p: p.outPath == pkg.outPath) list;

          full = evalConfig {
            services.soft-kvm.serve = {
              enable = true;
              port = 14874;
              listenAddress = "127.0.0.1";
              tokenFile = "/run/secrets/soft-kvm-serve-token";
              extraArgs = [
                "--instance"
                "desk"
              ];
              openFirewall = true;
            };
            services.soft-kvm.connect = {
              enable = true;
              tokenFile = "/run/secrets/soft-kvm-connect-token";
              user = "alice";
              extraArgs = [
                "--trigger"
                "keyboard"
                "--declare-hid"
                "keyboard 046d:c548:1"
                "--declare-screen"
                ''"LG 4K" dp1 lg''
                "-A"
                "take-screen"
              ];
            };
          };

          minimal = evalConfig {
            services.soft-kvm.serve = {
              enable = true;
              tokenFile = /run/secrets/path-literal-token;
              extraArgs = [ "--no-advertise" ];
              openFirewall = true;
            };
            services.soft-kvm.connect = {
              enable = true;
              tokenFile = /run/secrets/path-literal-token;
              enableDDC = false;
              enableHIDUdev = false;
            };
          };

          disabled = evalConfig { };

          serveUnit = full.config.systemd.units."soft-kvm-serve.service".text;
          connectUnit = full.config.systemd.user.units."soft-kvm.service".text;
          minimalServeUnit = minimal.config.systemd.units."soft-kvm-serve.service".text;
          minimalConnectUnit = minimal.config.systemd.user.units."soft-kvm.service".text;

          assertions = [
            {
              name = "serve uses LoadCredential and unsets SOFTKVM_TOKEN";
              ok =
                lib.hasInfix "LoadCredential=token:/run/secrets/soft-kvm-serve-token" serveUnit
                && lib.hasInfix "Environment=SOFTKVM_TOKEN_FILE=%d/token" serveUnit
                && lib.hasInfix "UnsetEnvironment=SOFTKVM_TOKEN" serveUnit;
            }
            {
              name = "serve places extraArgs before listenAddress:port";
              ok = lib.hasInfix ''"--instance" "desk" "127.0.0.1:14874"'' serveUnit;
            }
            {
              name = "serve openFirewall opens TCP port and mDNS UDP 5353";
              ok =
                lib.elem 14874 full.config.networking.firewall.allowedTCPPorts
                && lib.elem 5353 full.config.networking.firewall.allowedUDPPorts;
            }
            {
              name = "serve --no-advertise precedes default port and skips UDP 5353";
              ok =
                lib.hasInfix ''"--no-advertise" "14873"'' minimalServeUnit
                && lib.elem 14873 minimal.config.networking.firewall.allowedTCPPorts
                && !(lib.elem 5353 minimal.config.networking.firewall.allowedUDPPorts);
            }
            {
              name = "path literal tokenFile is not copied into /nix/store";
              ok =
                lib.hasInfix "LoadCredential=token:/run/secrets/path-literal-token" minimalServeUnit
                && lib.hasInfix "Environment=SOFTKVM_TOKEN_FILE=/run/secrets/path-literal-token" minimalConnectUnit
                && lib.hasInfix ''"-r" "/run/secrets/path-literal-token"'' minimalConnectUnit;
            }
            {
              name = "connect gates startup with ExecCondition test -r and optional ConditionUser";
              ok =
                lib.hasInfix "ExecCondition=" connectUnit
                && lib.hasInfix ''/bin/test" "-r" "/run/secrets/soft-kvm-connect-token"'' connectUnit
                && lib.hasInfix "ConditionUser=alice" connectUnit
                && !(lib.hasInfix "ConditionUser=" minimalConnectUnit);
            }
            {
              name = "connect sets SOFTKVM_TOKEN_FILE and unsets SOFTKVM_TOKEN";
              ok =
                lib.hasInfix "Environment=SOFTKVM_TOKEN_FILE=/run/secrets/soft-kvm-connect-token" connectUnit
                && lib.hasInfix "UnsetEnvironment=SOFTKVM_TOKEN" connectUnit;
            }
            {
              name = "connect keeps inherited user PATH (no NixOS default PATH override)";
              ok = !(lib.hasInfix ''Environment="PATH='' connectUnit);
            }
            {
              name = "connect escapes quoted multi-word screen declarations in ExecStart";
              ok = lib.hasInfix ''"--declare-screen" "\"LG 4K\" dp1 lg"'' connectUnit;
            }
            {
              name = "connect wraps binary for ddcutil and enables i2c/udev unless disabled";
              ok =
                lib.hasInfix ''-wrapped/bin/soft-kvm" "connect"'' connectUnit
                && full.config.hardware.i2c.enable
                && hasPkg full.pkgs.logitech-udev-rules full.config.services.udev.packages
                && hasPkg full.pkgs.ddcutil full.config.environment.systemPackages
                && hasPkg self.packages.${system}.default full.config.environment.systemPackages
                && lib.hasInfix ''"${builtins.unsafeDiscardStringContext (lib.getExe self.packages.${system}.default)}" "connect"'' minimalConnectUnit
                && !(lib.hasInfix "-wrapped/bin/soft-kvm" minimalConnectUnit)
                && !minimal.config.hardware.i2c.enable
                && !(hasPkg minimal.pkgs.logitech-udev-rules minimal.config.services.udev.packages)
                && !(hasPkg minimal.pkgs.ddcutil minimal.config.environment.systemPackages);
            }
            {
              name = "disabled module makes no system changes";
              ok =
                !disabled.config.hardware.i2c.enable
                && !(hasPkg self.packages.${system}.default disabled.config.environment.systemPackages)
                && !(hasPkg disabled.pkgs.logitech-udev-rules disabled.config.services.udev.packages)
                && !(disabled.config.systemd.units ? "soft-kvm-serve.service")
                && !(disabled.config.systemd.user.units ? "soft-kvm.service");
            }
          ];

          failed = builtins.filter (a: !a.ok) assertions;
        in
        {
          nixos-module =
            if failed != [ ] then
              throw "nixosModules.default check failed: ${lib.concatMapStringsSep ", " (a: a.name) failed}"
            else
              pkgs.runCommandLocal "soft-kvm-nixos-module-check" { } ''
                touch "$out"
              '';
        }
      );
    };
}
