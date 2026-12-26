# SPDX-FileCopyrightText: 2026 Brice Arnould
#
# SPDX-License-Identifier: MIT OR Apache-2.0

{
  description = "soft-kvm dev shell and build tooling (contributor flake)";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";
  };

  outputs = { nixpkgs, ... }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" "x86_64-darwin" "aarch64-darwin" ];
      forAll = nixpkgs.lib.genAttrs systems;
      pkgsFor = system: import nixpkgs {
        inherit system;
      };
    in
    {
      devShells = forAll (system:
        let
          pkgs = pkgsFor system;
        in
        {
          # The shell unstable.yml and stable.yml run in. NoCC: with CGO off,
          # nothing uses the C toolchain mkShell adds.
          ci = pkgs.mkShellNoCC {
            buildInputs = with pkgs; [
              go
              golangci-lint
              goreleaser
              rcodesign
              just
              reuse
              dprint
            ];
            CGO_ENABLED = "0";
          };

          default = pkgs.mkShell {
            buildInputs = with pkgs; [
              go
              gopls
              golangci-lint
              rcodesign
              just
              dprint
              reuse
            ] ++ pkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux [
              ddcutil
            ];

            shellHook = ''
              export CGO_ENABLED=0
              # Automatically configure git hooks
              just setup-hooks 2>/dev/null || true
            '';
          };
        });

      formatter = forAll (system: (pkgsFor system).nixpkgs-fmt);
    };
}
