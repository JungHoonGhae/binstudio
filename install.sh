#!/bin/sh
# Install BinStudio (`binstudio` and `binstudio-app`) from the prebuilt GitHub release.
#
#   curl -fsSL https://raw.githubusercontent.com/JungHoonGhae/binstudio/main/install.sh | sh
#
# The script picks the release archive for this machine, checks it against the release's
# SHA256SUMS.txt, and copies both binaries into ~/.local/bin. It never runs sudo.
#
# Environment variables, set on the `sh` side of the pipe
# (for example `curl -fsSL .../install.sh | BINSTUDIO_VERSION=v0.1.0 sh`):
#   BINSTUDIO_VERSION      release to install, such as v0.1.0 (default: the latest release)
#   BINSTUDIO_INSTALL_DIR  directory for the binaries (default: ~/.local/bin)
#
# Everything runs inside main, which is called on the last line, so a partial download
# cannot run part of the script.

say() {
    printf '%s\n' "$*"
}

die() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

# Stops with a pointer to building from source when no prebuilt binary fits this machine.
no_prebuilt() {
    printf 'error: %s\n' "$1" >&2
    printf 'Build BinStudio from source instead: https://github.com/%s#getting-started\n' "$repo" >&2
    exit 1
}

detect_platform() {
    os=$(uname -s)
    arch=$(uname -m)
    if [ "$os" = Darwin ] && [ "$arch" = x86_64 ] &&
        [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || true)" = 1 ]; then
        arch=arm64 # this shell runs under Rosetta 2 on Apple silicon
    fi
    case "$os/$arch" in
        Darwin/arm64 | Darwin/aarch64)
            target=aarch64-apple-darwin platform="macOS on Apple silicon" ;;
        Darwin/x86_64)
            target=x86_64-apple-darwin platform="macOS on Intel (x86_64)" ;;
        Linux/x86_64 | Linux/amd64)
            target=x86_64-unknown-linux-gnu platform="Linux on x86_64" ;;
        Linux/aarch64 | Linux/arm64)
            target=aarch64-unknown-linux-gnu platform="Linux on arm64" ;;
        MINGW* | MSYS* | CYGWIN*)
            die "this script installs BinStudio on macOS and Linux. On Windows, run this in PowerShell instead: irm https://raw.githubusercontent.com/$repo/main/install.ps1 | iex" ;;
        *)
            no_prebuilt "BinStudio has no prebuilt binaries for $os on $arch." ;;
    esac
}

pick_tools() {
    if command -v curl >/dev/null 2>&1; then
        downloader=curl
    elif command -v wget >/dev/null 2>&1; then
        downloader=wget
    else
        die "this script needs curl or wget to download BinStudio. Install one of them and run it again."
    fi
    if command -v sha256sum >/dev/null 2>&1; then
        sha256_tool=sha256sum
    elif command -v shasum >/dev/null 2>&1; then
        sha256_tool=shasum
    else
        die "this script needs sha256sum or shasum to verify the download, and neither was found. Install one of them (coreutils provides sha256sum) and run it again."
    fi
}

download() {
    if [ "$downloader" = curl ]; then
        curl --proto '=https' --tlsv1.2 --fail --silent --show-error --location --retry 3 \
            --output "$2" "$1"
    else
        wget --https-only --quiet --output-document="$2" "$1"
    fi || die "could not download $1"
}

sha256_of() {
    if [ "$sha256_tool" = sha256sum ]; then
        sha256sum "$1"
    else
        shasum -a 256 "$1"
    fi | awk '{ print tolower($1) }'
}

# version_at_least VERSION MAJOR MINOR succeeds when VERSION (such as 2.35) >= MAJOR.MINOR.
version_at_least() {
    major=${1%%.*}
    minor=${1#*.}
    minor=${minor%%[!0-9]*}
    [ "$major" -gt "$2" ] || { [ "$major" -eq "$2" ] && [ "$minor" -ge "$3" ]; }
}

# The Linux binaries link against glibc: binstudio needs 2.34 or newer, binstudio-app 2.39.
check_glibc() {
    install_app=1
    glibc_note=""
    [ "$os" = Linux ] || return 0
    glibc=$(getconf GNU_LIBC_VERSION 2>/dev/null | awk '$1 == "glibc" { print $2 }')
    if [ -z "$glibc" ]; then
        glibc=$(ldd --version 2>&1 | awk 'NR == 1 && /GLIBC|GNU libc/ { print $NF }')
    fi
    case "$glibc" in
        [0-9]*.[0-9]*) ;;
        *) no_prebuilt "the prebuilt Linux binaries need glibc, which this system does not appear to use (musl-based systems such as Alpine are not supported)." ;;
    esac
    if ! version_at_least "$glibc" 2 34; then
        no_prebuilt "binstudio needs glibc 2.34 or newer, and this system has glibc $glibc."
    fi
    if ! version_at_least "$glibc" 2 39; then
        install_app=0
        glibc_note="binstudio-app was not installed: it needs glibc 2.39 or newer (for example Ubuntu 24.04 or Debian 13), and this system has glibc $glibc. The binstudio command-line tool works here."
    fi
}

print_path_hint() {
    case ":${PATH:-}:" in
        *":$install_dir:"*) return 0 ;;
    esac
    if [ -n "${HOME:-}" ] && [ "$install_dir" = "$HOME/.local/bin" ]; then
        # shellcheck disable=SC2016 # printed for the user's profile, expanded there
        path_entry='$HOME/.local/bin'
    else
        path_entry=$install_dir
    fi
    say ""
    # shellcheck disable=SC2088 # the profile names are printed, not opened
    case "${SHELL:-}" in
        */fish)
            say "$install_dir is not on your PATH. Run this once in fish, then open a new terminal:"
            say "    fish_add_path \"$path_entry\""
            return 0 ;;
        */zsh) profile="~/.zshrc" ;;
        */bash) if [ "$os" = Darwin ]; then profile="~/.bash_profile"; else profile="~/.bashrc"; fi ;;
        *) profile="~/.profile" ;;
    esac
    say "$install_dir is not on your PATH. Add this line to $profile, then open a new terminal:"
    say "    export PATH=\"$path_entry:\$PATH\""
}

main() {
    set -eu
    repo=JungHoonGhae/binstudio

    tmp_dir=""
    trap 'if [ -n "$tmp_dir" ]; then rm -rf "$tmp_dir"; fi' EXIT
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM

    detect_platform
    pick_tools

    version=${BINSTUDIO_VERSION:-latest}
    case "$version" in
        latest)
            base_url="https://github.com/$repo/releases/latest/download"
            release="the latest BinStudio release" ;;
        *)
            version="v${version#v}"
            base_url="https://github.com/$repo/releases/download/$version"
            release="BinStudio $version" ;;
    esac

    install_dir=${BINSTUDIO_INSTALL_DIR:-}
    if [ -z "$install_dir" ]; then
        [ -n "${HOME:-}" ] || die "HOME is not set. Set BINSTUDIO_INSTALL_DIR to the directory to install into."
        install_dir="$HOME/.local/bin"
    fi

    say "Installing $release for $platform into $install_dir."
    tmp_dir=$(mktemp -d "${TMPDIR:-/tmp}/binstudio-install.XXXXXX") ||
        die "could not create a temporary directory"

    download "$base_url/SHA256SUMS.txt" "$tmp_dir/SHA256SUMS.txt"
    archive="binstudio-$target.tar.gz"
    expected=$(awk -v name="$archive" '{ file = $2; sub(/^\*/, "", file); if (file == name) { print tolower($1); exit } }' "$tmp_dir/SHA256SUMS.txt")
    [ -n "$expected" ] || no_prebuilt "there are no prebuilt binaries of $release for $platform ($target)."
    check_glibc

    say "Downloading $archive..."
    download "$base_url/$archive" "$tmp_dir/$archive"
    actual=$(sha256_of "$tmp_dir/$archive")
    [ "$actual" = "$expected" ] ||
        die "checksum mismatch for $archive: SHA256SUMS.txt lists $expected, but the download is $actual. Nothing was installed."
    say "Verified $archive against SHA256SUMS.txt."

    tar -xzf "$tmp_dir/$archive" -C "$tmp_dir" || die "could not unpack $archive"
    unpacked="$tmp_dir/binstudio-$target"
    [ -f "$unpacked/binstudio" ] && [ -f "$unpacked/binstudio-app" ] ||
        die "$archive does not contain binstudio-$target/binstudio and binstudio-app"
    mkdir -p "$install_dir" ||
        die "could not create $install_dir. Set BINSTUDIO_INSTALL_DIR to a directory you can write to."
    install_dir=$(cd "$install_dir" && pwd) || die "could not open $install_dir"
    installed=binstudio
    install -m 755 "$unpacked/binstudio" "$install_dir/binstudio" ||
        die "could not write $install_dir/binstudio"
    if [ "$install_app" = 1 ]; then
        install -m 755 "$unpacked/binstudio-app" "$install_dir/binstudio-app" ||
            die "could not write $install_dir/binstudio-app"
        installed="binstudio and binstudio-app"
    fi

    installed_version=$("$install_dir/binstudio" --version </dev/null 2>&1) ||
        die "the installed $install_dir/binstudio did not run: $installed_version"
    say "Installed $installed into $install_dir."
    say "$installed_version"

    print_path_hint
    if [ -n "$glibc_note" ]; then
        say ""
        say "Note: $glibc_note"
    fi
    if [ "$os" = Darwin ]; then example=/usr/bin/sqlite3; else example=/bin/ls; fi
    say ""
    say "Next steps:"
    printf '    %-36s  # %s\n' "binstudio install-skill --agent all" \
        "add the BinStudio skill to Claude Code, Codex, and Cursor"
    printf '    %-36s  # %s\n' "binstudio inspect $example" "any Mach-O, ELF, or PE file"
}

main "$@"
