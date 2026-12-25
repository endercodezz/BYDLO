# The released x86_64 archive with library paths for NixOS. Nothing is compiled.
# `archive` is bydlo-<version>-linux-x86_64.tar.gz, see release.json.
{
  lib,
  stdenv,
  callPackage,
  autoPatchelfHook,
  copyDesktopItems,
  version,
  archive,
}:
let
  common = callPackage ./common.nix { };
in
stdenv.mkDerivation {
  pname = "bydlo";
  inherit version;
  src = archive;
  # The archive has no top-level directory.
  sourceRoot = ".";

  nativeBuildInputs = [
    autoPatchelfHook
    copyDesktopItems
  ];
  buildInputs = common.runtimeLibraries ++ [ (lib.getLib stdenv.cc.cc) ];
  runtimeDependencies = map lib.getLib common.runtimeLibraries;

  dontConfigure = true;
  dontBuild = true;
  dontStrip = true;

  desktopItems = [ common.desktopItem ];

  installPhase = ''
    runHook preInstall
    install -Dm755 -t "$out/libexec/bydlo" bydlo bydlo-helper
    cp -R components "$out/libexec/bydlo/components"
    ${common.installShared}
    cp -R LICENSE licenses "$out/share/doc/bydlo/"
    runHook postInstall
  '';

  passthru = { inherit (common) runtimeLibraries; };

  meta = common.meta // {
    platforms = [ "x86_64-linux" ];
    sourceProvenance = [ lib.sourceTypes.binaryNativeCode ];
  };
}
