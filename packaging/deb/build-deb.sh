#!/usr/bin/env bash
set -euo pipefail

ARCH=""
DEB_VERSION=""
DOTNET_VERSION=""
OUTPUT_DIR="dist"

usage() {
    cat <<'EOF'
Usage: build-deb.sh --arch <amd64|arm64> [--version <deb-version>] [--dotnet-version <semver>] [--output <dir>]
If --version is omitted, <Version> is read from Directory.Build.props.
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --arch)
            ARCH="${2:-}"
            shift 2
            ;;
        --version)
            DEB_VERSION="${2:-}"
            shift 2
            ;;
        --dotnet-version)
            DOTNET_VERSION="${2:-}"
            shift 2
            ;;
        --output)
            OUTPUT_DIR="${2:-}"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown argument: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
APP_VERSION=""
if [ -f "$REPO_ROOT/Directory.Build.props" ]; then
    APP_VERSION="$(sed -n 's:.*<Version>\([^<]*\)</Version>.*:\1:p' "$REPO_ROOT/Directory.Build.props" | head -n 1 | tr -d '[:space:]')"
fi

if [ -z "$ARCH" ]; then
    usage >&2
    exit 1
fi

if [ -z "$DEB_VERSION" ]; then
    if [ -n "$APP_VERSION" ]; then
        DEB_VERSION="$APP_VERSION"
    else
        echo "Error: --version was not provided and <Version> could not be read from Directory.Build.props" >&2
        exit 1
    fi
fi

case "$ARCH" in
    amd64)
        RID="linux-x64"
        ;;
    arm64)
        RID="linux-arm64"
        ;;
    *)
        echo "Unsupported architecture: $ARCH (expected amd64 or arm64)" >&2
        exit 1
        ;;
esac

if [ -z "$DOTNET_VERSION" ]; then
    DOTNET_VERSION="$(printf '%s' "$DEB_VERSION" | grep -oE '^[0-9]+(\.[0-9]+){1,3}' || true)"
    if [ -z "$DOTNET_VERSION" ]; then
        if [ -n "$APP_VERSION" ]; then
            DOTNET_VERSION="$APP_VERSION"
        else
            echo "Error: could not determine DOTNET_VERSION from DEB_VERSION or Directory.Build.props" >&2
            exit 1
        fi
    fi
fi

mkdir -p "$OUTPUT_DIR"
OUTPUT_DIR="$(cd "$OUTPUT_DIR" && pwd)"

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

PUB_CLI="$WORK_DIR/publish-cli"
PUB_WEB="$WORK_DIR/publish-web"
STAGE="$WORK_DIR/stage"

echo "Publishing UTools.Cli ($RID, version $DOTNET_VERSION)..."
dotnet publish "$REPO_ROOT/UTools.Cli/UTools.Cli.csproj" \
    -c Release \
    -r "$RID" \
    --self-contained true \
    -p:PublishSingleFile=false \
    -p:PublishDocumentationFile=false \
    -p:SatelliteResourceLanguages=ru \
    -p:DebugType=none \
    -p:DebugSymbols=false \
    -p:Version="$DOTNET_VERSION" \
    -o "$PUB_CLI"

echo "Publishing UTools.Web ($RID, version $DOTNET_VERSION)..."
dotnet publish "$REPO_ROOT/UTools.Web/UTools.Web.csproj" \
    -c Release \
    -r "$RID" \
    --self-contained true \
    -p:PublishSingleFile=false \
    -p:PublishDocumentationFile=false \
    -p:SatelliteResourceLanguages=ru \
    -p:DebugType=none \
    -p:DebugSymbols=false \
    -p:Version="$DOTNET_VERSION" \
    -o "$PUB_WEB"

echo "Staging package layout..."
mkdir -p \
    "$STAGE/DEBIAN" \
    "$STAGE/usr/lib/utools" \
    "$STAGE/usr/bin" \
    "$STAGE/etc/default" \
    "$STAGE/lib/systemd/system" \
    "$STAGE/usr/share/applications" \
    "$STAGE/usr/share/pixmaps" \
    "$STAGE/usr/share/doc/utools"

cp -a "$PUB_CLI/." "$STAGE/usr/lib/utools/"
cp -a "$PUB_WEB/." "$STAGE/usr/lib/utools/"

rm -f \
    "$STAGE/usr/lib/utools/appsettings.Development.json" \
    "$STAGE/usr/lib/utools/web.config" \
    "$STAGE/usr/lib/utools/createdump" \
    "$STAGE/usr/lib/utools/libmscordaccore.so" \
    "$STAGE/usr/lib/utools/libmscordbi.so" \
    "$STAGE/usr/lib/utools/libcoreclrtraceptprovider.so" \
    "$STAGE/usr/lib/utools/"*.pdb \
    "$STAGE/usr/lib/utools/"*.xml

ln -s /usr/lib/utools/utools-cli "$STAGE/usr/bin/utools-cli"

install -m 0755 "$SCRIPT_DIR/launcher/utools" "$STAGE/usr/bin/utools"
install -m 0644 "$SCRIPT_DIR/applications/utools.desktop" "$STAGE/usr/share/applications/utools.desktop"
install -m 0644 "$SCRIPT_DIR/etc/default/utools" "$STAGE/etc/default/utools"
install -m 0644 "$SCRIPT_DIR/systemd/utools.service" "$STAGE/lib/systemd/system/utools.service"
install -m 0644 "$REPO_ROOT/UTools.Web/wwwroot/icon.png" "$STAGE/usr/share/pixmaps/utools.png"
install -m 0644 "$SCRIPT_DIR/copyright" "$STAGE/usr/share/doc/utools/copyright"

chmod 0755 "$STAGE/usr/lib/utools/UTools.Web" "$STAGE/usr/lib/utools/utools-cli" "$STAGE/usr/bin/utools"

cp "$SCRIPT_DIR/DEBIAN/conffiles" "$STAGE/DEBIAN/conffiles"
cp "$SCRIPT_DIR/DEBIAN/postinst" "$STAGE/DEBIAN/postinst"
cp "$SCRIPT_DIR/DEBIAN/prerm" "$STAGE/DEBIAN/prerm"
cp "$SCRIPT_DIR/DEBIAN/postrm" "$STAGE/DEBIAN/postrm"

sed -i 's/\r$//' \
    "$STAGE/usr/bin/utools" \
    "$STAGE/usr/share/applications/utools.desktop" \
    "$STAGE/etc/default/utools" \
    "$STAGE/lib/systemd/system/utools.service" \
    "$STAGE/usr/share/doc/utools/copyright" \
    "$STAGE/DEBIAN/conffiles" \
    "$STAGE/DEBIAN/postinst" \
    "$STAGE/DEBIAN/prerm" \
    "$STAGE/DEBIAN/postrm"

chmod 0644 "$STAGE/DEBIAN/conffiles"
chmod 0755 "$STAGE/DEBIAN/postinst" "$STAGE/DEBIAN/prerm" "$STAGE/DEBIAN/postrm"

INSTALLED_SIZE="$(du -sk "$STAGE/usr" "$STAGE/etc" "$STAGE/lib" | awk '{s+=$1} END {print s}')"

cat > "$STAGE/DEBIAN/control" <<EOF
Package: utools
Version: ${DEB_VERSION}
Section: admin
Priority: optional
Architecture: ${ARCH}
Installed-Size: ${INSTALLED_SIZE}
Maintainer: hompain <hompain@gmail.com>
Depends: libc6, libgcc-s1, libstdc++6, zlib1g, ca-certificates, passwd, sudo, util-linux, libicu80 | libicu78 | libicu76 | libicu74 | libicu72 | libicu70 | libicu67, libssl3t64 | libssl3 | libssl1.1
Recommends: systemd, ufw, rsync, zstd, smartmontools, parted, iproute2, iputils-ping, dnsutils, cifs-utils, nfs-common, mdadm, samba, acl
Description: UTools Linux administration web interface and CLI
 UTools provides a Blazor Server web interface and a companion CLI tool
 (utools-cli) for administering Linux systems: users and groups, APT/dpkg
 packages, networking (NetworkManager/Netplan), disks and RAID, UFW
 firewall, Samba network shares, backups, and system settings (SSH,
 console locale, date/time and NTP, swap, journald/coredump limits,
 power actions, HTTPS, and service/manual/one-shot runtime modes).
 .
 The web service runs as the unprivileged 'utools' system user and
 authenticates sessions via real Linux system accounts using su/sudo.
EOF
chmod 0644 "$STAGE/DEBIAN/control"

OUT_DEB="$OUTPUT_DIR/utools_${DEB_VERSION}_${ARCH}.deb"
rm -f "$OUT_DEB" "$OUT_DEB.sha256"

echo "Building $OUT_DEB..."
dpkg-deb -Zxz -z9 --build --root-owner-group "$STAGE" "$OUT_DEB"

(
    cd "$OUTPUT_DIR"
    sha256sum "$(basename "$OUT_DEB")" > "$(basename "$OUT_DEB").sha256"
)

echo "Package file size:"
ls -lh "$OUT_DEB"
echo "Package metadata:"
dpkg-deb --info "$OUT_DEB"
