#!/bin/bash
# Lets macOS open this BYDLO download, which has no Apple developer signature.
#
# Run it in Terminal: type "bash ", drag this file into the window and press Return.
# It removes the "downloaded from the internet" mark from the BYDLO files next to it and opens
# the installer. It needs no password, changes no system settings and uses no network.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"

language=$(defaults read -g AppleLanguages 2>/dev/null | sed -n 2p) || language=
message() { # English, Russian
    case "$language" in
        *ru*) printf '%s\n' "$2" ;;
        *) printf '%s\n' "$1" ;;
    esac
}

packages=(bydlo-*-macos-*.pkg)
if [[ ${#packages[@]} -gt 1 ]]; then
    message "There are several BYDLO packages here. Keep only the one you need and try again." \
        "Здесь несколько пакетов BYDLO. Оставьте один нужный и повторите." >&2
    exit 1
fi

if [[ -f "${packages[0]}" ]]; then
    if xattr -p com.apple.quarantine "${packages[0]}" >/dev/null 2>&1; then
        xattr -d com.apple.quarantine "${packages[0]}"
    fi
    message "Done. Opening the BYDLO installer." "Готово. Открываю установщик BYDLO."
    open "${packages[0]}"
elif [[ -f bydlo && -f bydlo-helper && -d components ]]; then
    # Named files only: the archive may have been unpacked into a folder with other downloads.
    xattr -dr com.apple.quarantine bydlo bydlo-helper components
    message "Done. Start BYDLO from this folder: ./bydlo" "Готово. Запустите BYDLO из этого каталога: ./bydlo"
else
    message "BYDLO was not found next to this script. Unpack the whole download and try again." \
        "Рядом со скриптом нет BYDLO. Распакуйте скачанный файл целиком и повторите." >&2
    exit 1
fi
