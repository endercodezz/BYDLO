# What the source build and the released build share: libraries, launcher, layout, metadata.
{
  lib,
  pkgs,
  makeDesktopItem,
  fontconfig,
  libxkbcommon,
  wayland,
}:
let
  # nixpkgs moved the X11 libraries out of `xorg`; accept both layouts.
  x11 = name: old: pkgs.${name} or pkgs.xorg.${old};
in
{
  # winit and softbuffer load these with dlopen at run time.
  runtimeLibraries = [
    fontconfig
    libxkbcommon
    wayland
    (x11 "libx11" "libX11")
    (x11 "libxcursor" "libXcursor")
    (x11 "libxi" "libXi")
    (x11 "libxrandr" "libXrandr")
    (x11 "libxcb" "libxcb")
  ];

  desktopItem = makeDesktopItem {
    name = "bydlo";
    desktopName = "BYDLO";
    genericName = "VPN client";
    comment = "Bypass Your Digital Limitations Online";
    exec = "bydlo";
    icon = "bydlo";
    categories = [ "Network" ];
    keywords = [
      "VPN"
      "proxy"
      "sing-box"
      "Xray"
    ];
    startupWMClass = "bydlo";
    extraConfig = {
      "GenericName[ru]" = "VPN-клиент";
      "Comment[ru]" = "Одно приложение. Все протоколы.";
    };
  };

  # current_exe resolves the bin symlink. Both programs find the same read-only
  # archives next to their executable and unpack them into separate data directories.
  # The helper reads the path of OpenVPN from `openvpn-path` (ADR-0013).
  installShared = ''
    mkdir -p "$out/bin"
    ln -s ../libexec/bydlo/bydlo "$out/bin/bydlo"
    echo "${pkgs.openvpn}/bin/openvpn" > "$out/libexec/bydlo/openvpn-path"
    install -Dm644 ${../ui/assets/bydlo.svg} "$out/share/icons/hicolor/scalable/apps/bydlo.svg"
    install -Dm644 ${../ui/assets/bydlo-256.png} "$out/share/icons/hicolor/256x256/apps/bydlo.png"
    install -Dm644 THIRD_PARTY_NOTICES.md "$out/share/doc/bydlo/THIRD_PARTY_NOTICES.md"
  '';

  meta = {
    description = "One app. Every protocol: VPN and proxy client with a privileged helper";
    homepage = "https://github.com/endercodezz/BYDLO";
    license = lib.licenses.gpl3Plus;
    mainProgram = "bydlo";
  };
}
