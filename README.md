# nginx JA4 dynamic module

This HTTP module exports `$ja4` and `$ja4_raw` for incoming TLS connections,
using the shared parser in `ja4.c`. HTTP/3 connections export QUIC fingerprints
where the target nginx supports HTTP/3. No nginx patch is required.

CI builds and tests modules against Debian 12 and 13 nginx packages.
Debian 11 is excluded because it does not provide the `nginx-dev` package
used by this build.

CI also builds and tests amd64 `.so` modules for Ubuntu 22.04, 24.04 and
26.04. Ubuntu 22.04 uses the matching Ubuntu nginx source package and PCRE1
headers because it has no `nginx-dev`; the other releases use `nginx-dev`.
Download the module matching your distribution and nginx version from the
workflow artifacts or tagged releases, then follow the installation steps below
using that file. Ubuntu assets use names such as
`ngx_http_ja4_module-ubuntu22.04-amd64.so` and include build information,
checksums on releases, and artifact attestations.

CI also builds amd64 modules for RunCloud on Ubuntu 22.04, 24.04 and 26.04,
named `ngx_http_ja4_module-runcloud-ubuntu24.04-amd64.so` (with the matching
Ubuntu version). These builds target `nginx-rc` package
`1.31.9-1+ubuntu<version>+1`, reporting `nginx-rc/1.31.9.1`. They use the
checksum-pinned OpenResty 1.31.9.1 bundled nginx source and the vendor binary's
core feature switches, without adding `--with-compat`. Each stripped module
must pass the TLS integration suite with the original installed `nginx-rc`
executable before it is uploaded. This is tested compatibility, not a claim
of official RunCloud support or compatibility with other package versions.

RunCloud statically links OpenSSL. Its module builds set `JA4_OPENSSL_LIBS=''`
to resolve OpenSSL symbols from nginx-rc rather than link another OpenSSL
implementation. Other builds retain the default `-lssl -lcrypto`.
RunCloud modules use `/usr/lib/nginx-rc/modules`; load the module in the main
context of `/etc/nginx-rc/nginx.conf`, then check with `nginx-rc -t` before
reloading `nginx-rc`. Check how RunCloud manages the main configuration before
editing it. The Debian `modules-enabled` instructions below do not apply.

## Build and install on Debian

For nginx installed from Debian's repositories, use the matching `nginx-dev`
package. Run package installation and the installation/configuration steps below
as root; compile as an ordinary user.

```sh
apt-get update
apt-get install --no-install-recommends nginx nginx-dev build-essential \
    libssl-dev libpcre2-dev zlib1g-dev binutils
```

`nginx-dev` supplies the nginx headers and build scripts under
`/usr/share/nginx/src`. OpenSSL, PCRE2 and zlib development packages satisfy the
configure checks. See the [Debian nginx-dev package](https://packages.debian.org/bookworm/nginx-dev).

Check that the installed nginx and development package versions match:

```sh
dpkg-query -W -f='${Package} ${Version}\n' nginx nginx-dev
/usr/sbin/nginx -V
```

Use packages from the same Debian release and repository. If nginx comes from
nginx.org or a custom build, use its matching source and build options instead
of Debian's `nginx-dev` (see the source-build instructions below).

From this repository's root, build the dynamic module in a temporary directory.
The Makefile copies the development files there and checks `/usr/sbin/nginx -V`.
It adds `--with-http_v3_module` when the installed nginx has HTTP/3 support.

```sh
NGINX_BUILD_DIR="$(mktemp -d /tmp/nginx-ja4-build.XXXXXX)"
make NGINX_BINARY=/usr/sbin/nginx BUILD_DIR="$NGINX_BUILD_DIR"
```

Keep the repository in place during compilation: the module also builds
`ja4.c` and includes `ja4.h`. The output is
`$NGINX_BUILD_DIR/objs/ngx_http_ja4_module.so`; this does not rebuild or replace
the installed nginx executable.

Install the locally built module under `/usr/local/` to keep it separate from
Debian-managed package files. As root, install the resulting file (replace the build directory below with
the actual path printed by `echo "$NGINX_BUILD_DIR"` in the build shell):

```sh
install -d -m 755 /usr/local/lib/nginx/modules
install -m 755 /tmp/nginx-ja4-build.XXXXXX/objs/ngx_http_ja4_module.so \
    /usr/local/lib/nginx/modules/ngx_http_ja4_module.so
strip --strip-unneeded /usr/local/lib/nginx/modules/ngx_http_ja4_module.so
```

Create `/etc/nginx/modules-enabled/50-mod-http-ja4.conf` as root:

```nginx
load_module /usr/local/lib/nginx/modules/ngx_http_ja4_module.so;
```

Debian's default `/etc/nginx/nginx.conf` includes `modules-enabled/*.conf` in
the main context. For a custom configuration, add that include or the
`load_module` directive directly, exactly once. Then validate and reload as root:

```sh
nginx -t
systemctl reload nginx
```

Run the reload only if the configuration check succeeds. If nginx is not
running yet, use `systemctl start nginx`. Rebuild the module after nginx version
changes. A `module is not binary compatible` or module version error means the
source/build configuration does not match the installed executable; rebuild
against the matching package/source and verify again with `nginx -t`.

## Build against other nginx sources

Use the nginx source version matching the target executable. You need a C
toolchain and OpenSSL development headers. For a target built with
`--with-compat`, run this from the module repository, replacing both paths.

```sh
make NGINX_SOURCE=/path/to/nginx-source NGINX_BINARY=/path/to/nginx
```

The output is `build/objs/ngx_http_ja4_module.so`. Install it in your nginx
modules directory. Without `NGINX_BINARY`, Make looks for `nginx` on `PATH`
and then at `/usr/sbin/nginx`. If neither is available, the build warns and
continues without HTTP/3 capture.

Automatic detection only adds `--with-http_v3_module` to the default flags.
For cross-builds or custom configurations, set `NGINX_CONFIGURE` to the complete
set of required flags. This skips detection. For example, a compatible target
with HTTP/3 can use the following command.

```sh
make NGINX_SOURCE=/path/to/nginx-source \
    NGINX_CONFIGURE="--with-compat --with-http_ssl_module --with-http_v2_module --with-http_v3_module"
```

If running `./configure` directly, include `--with-http_v3_module` whenever
the target's `nginx -V` lists it. Match the other build options as well.
`--with-compat` does not make binaries portable across nginx versions
or arbitrary build configurations.
See nginx's [build options](https://nginx.org/en/docs/configure.html) for
`--with-compat` and `--add-dynamic-module`.

The optional `build-nginx.sh` contains the original Debian sbuild environment
setup for rebuilding nginx packages. It requires root, installs packages and
creates a builder user; it is separate from the module build above.

## Verify downloaded modules

Builds from the attestation-enabled workflow publish GitHub artifact attestations
for the final stripped modules and their build information. Verify a downloaded
module with the GitHub CLI before installing it:

```sh
gh attestation verify ngx_http_ja4_module-debian13-amd64.so \
    --repo szepeviktor/nginx-ja4-module \
    --signer-workflow szepeviktor/nginx-ja4-module/.github/workflows/build-release.yml
```

Use the Debian 12 filename when verifying that module. Verification binds the
file digest to this repository's workflow and source commit. Check the reported
source ref and commit against the release you intended to install.
`SHA256SUMS` remains available to check download integrity.

The original `v1.0.0` release predates this workflow change and has no artifact
attestations. Pull request builds do not publish attestations.

## Configuration

Load the module in the main context, before `http`:

```nginx
load_module /usr/local/lib/nginx/modules/ngx_http_ja4_module.so;

events {}
http {
    log_format ja4 '$remote_addr "$request" $status ja4=$ja4 raw=$ja4_raw';
    access_log /var/log/nginx/ja4.log ja4;

    server {
        listen 443 ssl;
        server_name example.com;
        ssl_certificate /path/to/fullchain.pem;
        ssl_certificate_key /path/to/privkey.pem;

        location / {
            proxy_set_header X-JA4 $ja4;
            proxy_set_header X-JA4-Raw $ja4_raw;
            proxy_pass http://127.0.0.1:8080;
        }
    }
}
```

For FastCGI, use `fastcgi_param JA4 $ja4;` and
`fastcgi_param JA4_RAW $ja4_raw;` alongside your usual parameters.
Validate with `nginx -t` before reloading.

Loading enables capture on all HTTP TLS server contexts. Plain HTTP and failed
parses have missing variables (empty when interpolated, `-` in access logs).
Client headers never supply the values. TLS must terminate at this nginx.

The initial ClientHello is retained across HelloRetryRequest and renegotiation,
and shared by keepalive requests, HTTP/2 streams and HTTP/3 streams. State belongs to nginx's
connection pool, so reloading into a configuration without the module is safe.
When upgrading from a version that registered an OpenSSL free callback, fully
restart nginx once to clear that callback from the existing master process.
The module leaves SNI, ALPN and certificate callbacks untouched. It installs an
OpenSSL context message callback. On compatibility builds it also wraps the
context's existing info callback to start capture on QUIC connections.
Other modules replacing either callback can conflict. If the QUIC read BIO
already has an extended callback or callback argument, capture is skipped.
DTLS and stream/mail modules are outside the module's scope.
Target OpenSSL 1.1.1 or 3.x; the tested build uses nginx 1.28.0 and OpenSSL 3.x.

## HTTP/3

TCP fingerprints start with `t`; QUIC fingerprints start with `q`, including
`$ja4_raw`. Existing TCP blocklist entries do not automatically cover QUIC
clients, whose ALPN and other ClientHello fields may also differ.

HTTP/3 is supported through two capture paths, selected at compile time:

- **Native OpenSSL QUIC API:** capture the ClientHello through the message callback.
- **nginx OpenSSL compatibility layer:** observe reads from nginx's memory BIO
  and assemble the first ClientHello across TLS records. nginx keeps its own
  QUIC message callback.

On compatibility builds, v1.1.0 omitted extensions that OpenSSL did not
recognize. Both capture paths now include all non-GREASE extension IDs.
Review stored HTTP/3 fingerprints and rules derived from v1.1.0 after upgrading.

There is no runtime switch. RunCloud builds explicitly set
`JA4_QUIC_MODE=native` because nginx-rc's static OpenSSL can be newer than the
build system's headers. Ordinary builds use `JA4_QUIC_MODE=auto` (the default).

| Release target | Packaged nginx | HTTP/3 capture |
| --- | --- | --- |
| Debian 12 | 1.22.1 | No HTTP/3 in the package |
| Ubuntu 22.04 | 1.18.0 | No HTTP/3 in the package |
| Ubuntu 24.04 | 1.24.0 | No HTTP/3 in the package |
| Debian 13 | 1.26.3 | Compatibility BIO capture |
| Ubuntu 26.04 | 1.28.3 | Compatibility BIO capture |
| RunCloud on Ubuntu 22.04, 24.04, 26.04 | nginx-rc 1.31.9.1 | Native message callback |

An nginx built with `--with-compat` can load a module compiled without QUIC.
If a QUIC listener is configured, `nginx -t` and startup warn that JA4 HTTP/3
capture is disabled. The check still succeeds and both variables are empty on
HTTP/3. Rebuild the module with `--with-http_v3_module` as described above.

Enable HTTP/3 in nginx with
`listen 443 quic;` alongside the existing `listen 443 ssl;` and the usual
certificate settings. Merely loading this module does not enable HTTP/3.

## Tests

Build a test nginx executable with `make` and `--with-http_v2_module` in addition
to the options above. From the repository root:

```sh
python3 tests/test_ja4.py
NGINX_BINARY=/path/to/nginx/objs/nginx \
JA4_MODULE=/path/to/nginx/objs/ngx_http_ja4_module.so \
python3 tests/test_nginx.py
NGINX_BINARY=/path/to/nginx/objs/nginx \
JA4_MODULE=/path/to/nginx/objs/ngx_http_ja4_module.so \
python3 tests/test_reload.py
NGINX_BINARY=/path/to/nginx/objs/nginx \
JA4_MODULE=/path/to/nginx/objs/ngx_http_ja4_module.so \
NGINX_BUILD_DIR=/path/to/nginx \
python3 tests/test_allocations.py
NGINX_BINARY=/path/to/nginx/objs/nginx \
JA4_MODULE=/path/to/nginx/objs/ngx_http_ja4_module.so \
python3 tests/test_quic.py
```

Tests run an isolated, unprivileged loopback server with temporary certificates.
They compare exported values with the actual ClientHello for TLS 1.2/1.3,
keepalive, SNI, absent SNI, session resumption and HelloRetryRequest. HTTP/2
tests use the optional Python `h2` package. Reload tests remove and restore the
module while checking TLS connections and worker stability. No system
configuration is changed.

HTTP/3 targets require the dependencies in `tests/requirements-quic.txt`.
Tests compare both variables with the ClientHello serialized by aioquic,
including fragmented handshakes, unrecognized extensions and GREASE. They
cover SNI and its absence, concurrent and sequential HTTP/3 streams, session
resumption, TCP on the same port, and unloading/reloading the module.
The release matrix requires `JA4_EXPECT_QUIC=none`, `compat` or `native` for
each target and checks the compiled capture path. Targets without HTTP/3 must
reject a QUIC listener; HTTP/3 targets must produce a correct fingerprint and
never silently skip for a missing client dependency or missing capture.
On HTTP/3 targets built with `--with-compat`, set `JA4_NO_QUIC_MODULE` to a
second module built without `--with-http_v3_module` to test that only a QUIC
listener triggers the configuration warning.

Allocation-failure tests relink the matching build's module objects into a
temporary test module with GNU linker wrappers; release modules contain no
fault-injection code. They fail each of the six parser/connection allocation
sites under TLS 1.2 and 1.3 and QUIC (seven sites on the compatibility path,
including the ClientHello buffer), check missing
variables and keepalive/HTTP/3 responses,
verify recovery on the next connection, and account for every parser allocation
and free. `make integration` runs these tests using `BUILD_DIR` (default: `build`);
set `JA4_OPENSSL_LIBS=''` for a test nginx that statically links OpenSSL.

Implementation references: [nginx SSL module source](https://github.com/nginx/nginx/blob/release-1.28.0/src/http/modules/ngx_http_ssl_module.c)
and [OpenSSL message callback API](https://docs.openssl.org/3.0/man3/SSL_CTX_set_msg_callback/).
