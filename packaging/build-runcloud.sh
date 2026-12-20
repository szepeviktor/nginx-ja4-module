#!/usr/bin/env bash
# Run only inside a disposable Ubuntu CI container, with /src and /inputs mounted.
set -euo pipefail

cd /src
# shellcheck source=/dev/null
. /etc/os-release
case "$VERSION_ID" in
    22.04|24.04|26.04) ;;
    *) echo "Unsupported Ubuntu version: $VERSION_ID" >&2; exit 1 ;;
esac
test "$(dpkg --print-architecture)" = amd64
package_version="1.31.9-1+ubuntu${VERSION_ID}+1"
source_sha256=71d49935bdc186dafc1f4b0a8ba44dba1bf4abc8ca52d4621f2039ec8fdcc95f

# Package installation must never launch a server in the build container.
printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d
chmod 755 /usr/sbin/policy-rc.d
apt-get update
apt-get install --no-install-recommends -y ca-certificates gnupg
gpg --batch --show-keys --with-colons /inputs/runcloud.key \
    | grep -Fx 'fpr:::::::::5F750E86C15BBBEDE744E693E8FB516CAF41CCF4:'
gpg --batch --yes --dearmor --output /usr/share/keyrings/runcloud.gpg /inputs/runcloud.key
printf 'deb [arch=amd64 signed-by=/usr/share/keyrings/runcloud.gpg] https://release.runcloud.io/ %s main\n' \
    "$VERSION_CODENAME" > /etc/apt/sources.list.d/runcloud.list
apt-get update
apt-get install --no-install-recommends -y \
    "nginx-rc=$package_version" build-essential binutils libssl-dev \
    libpcre2-dev zlib1g-dev libgd-dev libgeoip-dev openssl python3 python3-h2 python3-venv

python3 -m venv --system-site-packages /tmp/ja4-quic-tests
/tmp/ja4-quic-tests/bin/python3 -m pip install --no-cache-dir -r tests/requirements-quic.txt
export PATH="/tmp/ja4-quic-tests/bin:$PATH"

printf '%s  /inputs/openresty-1.31.9.1.tar.gz\n' "$source_sha256" | sha256sum --check
mkdir -p /tmp/ja4-runcloud-source
tar -xzf /inputs/openresty-1.31.9.1.tar.gz -C /tmp/ja4-runcloud-source
source_dir=/tmp/ja4-runcloud-source/openresty-1.31.9.1/bundle/nginx-1.31.9
python3 packaging/configure-runcloud.py "$source_dir" "$PWD"
make -C "$source_dir" -f objs/Makefile modules

# Test the final stripped file with the vendor executable before publishing it.
asset="ngx_http_ja4_module-runcloud-ubuntu${VERSION_ID}-amd64"
mkdir -p /tmp/ja4-runcloud-output
module="/tmp/ja4-runcloud-output/${asset}.so"
install -m 644 "$source_dir/objs/ngx_http_ja4_module.so" "$module"
strip --strip-unneeded "$module"
if readelf -d "$module" | grep -Eq 'NEEDED.*lib(ssl|crypto)'; then
    echo 'RunCloud module must use nginx-rc OpenSSL symbols' >&2
    exit 1
fi
make test
NGINX_BINARY=/usr/local/sbin/nginx-rc JA4_MODULE="$module" \
    JA4_OPENSSL_LIBS='' JA4_EXPECT_QUIC=native make integration BUILD_DIR="$source_dir"

mkdir -p dist
install -m 644 "$module" "dist/${asset}.so"
{
    cat /etc/os-release
    dpkg-query -W nginx-rc libc6 libssl-dev
    printf 'OpenResty source: https://openresty.org/download/openresty-1.31.9.1.tar.gz\n'
    printf 'OpenResty SHA256: %s\n' "$source_sha256"
    cc --version
    /usr/local/sbin/nginx-rc -V 2>&1
    cat "$source_dir/ja4-configure.txt"
    readelf -d "$module"
} > "dist/${asset}.buildinfo.txt"
