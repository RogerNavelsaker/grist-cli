{ pkgs, inputs, ... }:
let
  system = pkgs.stdenv.hostPlatform.system;
  mv = inputs.multiverse.multiverse.${system}.at "d5cc6833999746cffdfe0598f7bc801a57b887a9";
in
{
  imports = [ /workspace/common/main/devenv.nix ];

  packages = [
    mv.git
    mv.jq
    mv.ripgrep
    mv.cargo
    mv.rustc
    mv.rustfmt
    mv.clippy
    pkgs.curl
  ];
}
