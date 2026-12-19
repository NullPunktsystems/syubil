{
  description = "Syubil - Ultra-Fast Pure-Go Static Formal Contract Verifier";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs { inherit system; };
      in {
        devShells.default = pkgs.mkShell {
          name = "syubil-dev";

          nativeBuildInputs = with pkgs; [
            go
            gopls
            golangci-lint
            git
          ];
        };

        packages.default = pkgs.buildGoModule {
          pname = "syubil";
          version = "0.1.0";
          src = ./.;
          vendorHash = null;
          env.CGO_ENABLED = 0;
          subPackages = [ "cmd/syubil" ];
        };
      });
}
