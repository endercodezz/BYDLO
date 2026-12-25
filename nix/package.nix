# BYDLO desktop application and privileged helper for Linux, built from source.
{
  lib,
  rustPlatform,
  callPackage,
  pkg-config,
  patchelf,
  copyDesktopItems,
  fontconfig,
  libxkbcommon,
}:
let
  manifest = lib.importTOML ../Cargo.toml;
  common = callPackage ./common.nix { };
  components = callPackage ./components.nix { };
in
rustPlatform.buildRustPackage {
  pname = "bydlo";
  version = manifest.workspace.package.version;

  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      ../clippy.toml
      ../LICENSE
      ../THIRD_PARTY_NOTICES.md
      ../apps
      ../crates
      ../ui
      ../components/components.lock.json
    ];
  };

  cargoLock.lockFile = ../Cargo.lock;
  cargoBuildFlags = [
    "--package"
    "bydlo"
    "--package"
    "bydlo-helper"
  ];
  # The test suite runs in rust.yml with the safety lock; the package only builds.
  doCheck = false;

  nativeBuildInputs = [
    pkg-config
    patchelf
    copyDesktopItems
  ];
  buildInputs = [
    fontconfig
    libxkbcommon
  ];

  desktopItems = [ common.desktopItem ];

  postInstall = ''
    mkdir -p "$out/libexec/bydlo/components"
    mv "$out/bin/bydlo" "$out/bin/bydlo-helper" "$out/libexec/bydlo/"
    cp -L ${components}/* "$out/libexec/bydlo/components/"
    ${common.installShared}
  '';

  # A run path instead of a wrapper script: autostart records the real binary.
  postFixup = ''
    patchelf --add-rpath "${lib.makeLibraryPath common.runtimeLibraries}" "$out/libexec/bydlo/bydlo"
  '';

  passthru = {
    inherit components;
    inherit (common) runtimeLibraries;
  };

  meta = common.meta // {
    platforms = [
      "x86_64-linux"
      "aarch64-linux"
    ];
  };
}
