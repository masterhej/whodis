#!/bin/sh

set -eu

if [ "$#" -ne 3 ]; then
    echo "usage: package-gui-linux.sh <version> <build-directory> <output-directory>" >&2
    exit 2
fi

version=${1#v}
printf '%s\n' "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$' || {
    echo "invalid release version: $version" >&2; exit 2;
}
build_dir=$2
output_dir=$3
linuxdeploy=${LINUXDEPLOY:-linuxdeploy}

command -v cmake >/dev/null 2>&1 || { echo "cmake is required" >&2; exit 1; }
command -v "$linuxdeploy" >/dev/null 2>&1 || { echo "linuxdeploy is required" >&2; exit 1; }
[ -d "$output_dir" ] || { echo "output directory does not exist: $output_dir" >&2; exit 2; }

case "$(uname -m)" in
    x86_64|amd64) release_arch=x86_64 ;;
    aarch64|arm64) release_arch=aarch64 ;;
    *) echo "unsupported Linux architecture: $(uname -m)" >&2; exit 1 ;;
esac

set --
if [ -n "${NUSKI_SOURCE_DIR:-}" ]; then
    set -- "-DNUSKI_SOURCE_DIR=$NUSKI_SOURCE_DIR"
fi
cmake -S desktop -B "$build_dir" -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX=/usr \
    -DWHODIS_VERSION="$version" \
    -DWHODIS_REQUIRE_PINNED_NUSKI=ON \
    -DBUILD_TESTING=OFF "$@"
cmake --build "$build_dir" --parallel

app_dir="$build_dir/AppDir"
cmake -E remove_directory "$app_dir"
DESTDIR="$app_dir" cmake --install "$build_dir"
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
licenses="$app_dir/usr/share/licenses/whodis-gui"
"$script_dir/collect-go-licenses.sh" "$licenses/Go-Licenses"

desktop="$app_dir/usr/share/applications/net.cyberbrand.whodis.desktop"
metadata="$app_dir/usr/share/metainfo/net.cyberbrand.whodis.appdata.xml"
desktop-file-validate "$desktop"
appstreamcli validate --no-net "$metadata"

output="$output_dir/whodis-gui-${version}-${release_arch}.AppImage"
channel=latest
case "$version" in *-*) channel="v$version" ;; esac
update_information="gh-releases-zsync|masterhej|whodis|$channel|whodis-gui-*-${release_arch}.AppImage.zsync"
NO_STRIP=1 LDAI_VERSION="$version" LDAI_OUTPUT="$output" LDAI_UPDATE_INFORMATION="$update_information" "$linuxdeploy" \
    --appdir "$app_dir" \
    --desktop-file "$desktop" \
    --icon-file "$app_dir/usr/share/icons/hicolor/512x512/apps/net.cyberbrand.whodis.png" \
    --output appimage
# linuxdeploy's bundled zsyncmake writes the sidecar into the working directory.
zsync="$(basename "$output").zsync"
if [ -f "$zsync" ] && [ ! "$zsync" -ef "$output.zsync" ]; then
    mv "$zsync" "$output.zsync"
fi
test -x "$output"
test -s "$output.zsync"
python3 "$script_dir/check-appimage-update.py" "$output" --expected-channel "$update_information"
test -x "$app_dir/usr/bin/whodis-gui"
test -x "$app_dir/usr/libexec/whodis/whodis-gui-engine"
test -s "$licenses/THIRD_PARTY_NOTICES.md"
test -s "$licenses/Unicode-3.0.txt"
test -s "$licenses/Go-Licenses/MODULES.txt"
APPIMAGE_EXTRACT_AND_RUN=1 "$output" --appimage-version >/dev/null
APPIMAGE_EXTRACT_AND_RUN=1 timeout 60 "$output" --headless-audit
echo "Created $output"
