"""Configure the bundled OpenResty nginx for the installed RunCloud binary."""
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys


source = Path(sys.argv[1]).resolve()
module = Path(sys.argv[2]).resolve()
version_text = subprocess.check_output(
    ['/usr/local/sbin/nginx-rc', '-V'], stderr=subprocess.STDOUT, text=True)
if not re.search(r'^nginx version: nginx-rc/1\.31\.9\.1$', version_text, re.M):
    raise SystemExit('Unsupported RunCloud version; review the source pin and build settings')
if 'built with OpenSSL 3.' not in version_text:
    raise SystemExit('Expected RunCloud with OpenSSL 3.x')
openssl_version = re.search(r'built with OpenSSL (\d+)\.(\d+)\.(\d+)', version_text)
if openssl_version is None or tuple(map(int, openssl_version.groups())) < (3, 5, 1):
    raise SystemExit('Expected RunCloud with the native OpenSSL QUIC API')

# Keep the feature switches that determine nginx structures and its module
# signature. Vendor paths, compiler/linker flags and static third-party modules
# belong to the executable build, not to this standalone dynamic module.
# shlex only parses arguments: no vendor-supplied shell text is executed.
arguments = shlex.split(version_text.split('configure arguments: ', 1)[1])
features = list(dict.fromkeys(
    arg for arg in arguments
    if re.fullmatch(r'--(?:with|without)-[a-z0-9_-]+', arg)))
if '--with-compat' in features:
    raise SystemExit('RunCloud now enables --with-compat; review the build settings')
if '--with-http_ssl_module' not in features:
    raise SystemExit('RunCloud requires the HTTP SSL module')

command = ['./configure', *features,
           '--with-cc-opt=-O2 -fPIC',
           f'--add-dynamic-module={module}']
(source / 'ja4-configure.txt').write_text(shlex.join(command) + '\n')
print(shlex.join(command), flush=True)
# nginx-rc statically links and exports OpenSSL. Linking the module against
# Ubuntu's shared libssl would introduce a second OpenSSL implementation.
subprocess.run(command, cwd=source, check=True,
               env={**os.environ, 'JA4_OPENSSL_LIBS': '', 'JA4_QUIC_MODE': 'native'})
