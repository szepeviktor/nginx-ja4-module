#!/usr/bin/env bash
set -euo pipefail

# Run inside the matching official Ubuntu container, with the repository at /src.
cd /src
source /etc/os-release
: "${PACKAGE_VERSION:?Set PACKAGE_VERSION to a Debian-compatible version}"
dpkg --validate-version "$PACKAGE_VERSION"

# Use the distro's patched source, including on Jammy where nginx-dev is absent.
cat > /etc/apt/sources.list.d/ja4-source.list <<EOF
deb-src http://archive.ubuntu.com/ubuntu ${VERSION_CODENAME} main universe
deb-src http://archive.ubuntu.com/ubuntu ${VERSION_CODENAME}-updates main universe
deb-src http://security.ubuntu.com/ubuntu ${VERSION_CODENAME}-security main universe
EOF
apt-get update
pcre_dev=libpcre2-dev
if [[ "$VERSION_ID" == '22.04' ]]; then
    # nginx 1.18 predates PCRE2 support (introduced in nginx 1.21.5).
    pcre_dev=libpcre3-dev
fi
apt-get install --no-install-recommends -y \
    nginx build-essential dpkg-dev libssl-dev "$pcre_dev" zlib1g-dev \
    binutils openssl python3 python3-h2 ca-certificates

nginx_version=$(dpkg-query -W -f='${Version}' nginx-common)
source_version=$(dpkg-query -W -f='${source:Version}' nginx-common)
work=$(mktemp -d)
chmod 755 "$work"
cd "$work"
apt-get source "nginx=${source_version}"
source_dir=$(find "$work" -mindepth 1 -maxdepth 1 -type d -name 'nginx-*' -print -quit)
cd /src
make NGINX_SOURCE="$source_dir"
make test
NGINX_BINARY=/usr/sbin/nginx \
    JA4_MODULE=/src/build/objs/ngx_http_ja4_module.so make integration

arch=$(dpkg --print-architecture)
version="${PACKAGE_VERSION}-1~ubuntu${VERSION_ID}"
package="$work/package"
install -D -m 644 build/objs/ngx_http_ja4_module.so \
    "$package/usr/lib/nginx/modules/ngx_http_ja4_module.so"
strip --strip-unneeded "$package/usr/lib/nginx/modules/ngx_http_ja4_module.so"
install -d "$package/DEBIAN" "$package/etc/nginx/modules-enabled" "$work/debian"
printf '%s\n' 'load_module /usr/lib/nginx/modules/ngx_http_ja4_module.so;' \
    > "$package/etc/nginx/modules-enabled/50-mod-http-ja4.conf"
printf '%s\n' '/etc/nginx/modules-enabled/50-mod-http-ja4.conf' \
    > "$package/DEBIAN/conffiles"

# Derive runtime library dependencies from the built ELF object.
printf 'Source: nginx-ja4-module\n' > "$work/debian/control"
cd "$work"
dependencies=$(dpkg-shlibdeps -O -e"$package/usr/lib/nginx/modules/ngx_http_ja4_module.so")
cd /src
cat > "$package/DEBIAN/control" <<EOF
Package: libnginx-mod-http-ja4
Version: ${version}
Architecture: ${arch}
Maintainer: nginx-ja4-module maintainers <szepeviktor@users.noreply.github.com>
Section: httpd
Priority: optional
Depends: nginx (= ${nginx_version}), ${dependencies#shlibs:Depends=}
Description: JA4 TLS fingerprinting HTTP module for nginx
 Exports JA4 and raw JA4 fingerprints for incoming TLS connections.
EOF
mkdir -p dist
asset="libnginx-mod-http-ja4_${version}_${arch}"
dpkg-deb --root-owner-group --build "$package" "dist/${asset}.deb"
apt-get install --no-install-recommends -y "/src/dist/${asset}.deb"
/usr/sbin/nginx -t
NGINX_BINARY=/usr/sbin/nginx \
    JA4_MODULE=/usr/lib/nginx/modules/ngx_http_ja4_module.so make integration
{
    cat /etc/os-release
    dpkg-query -W nginx nginx-common libc6 libssl-dev libnginx-mod-http-ja4
    cc --version
    /usr/sbin/nginx -V 2>&1
} > "dist/${asset}.buildinfo.txt"
