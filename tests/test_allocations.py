"""Fail each JA4 allocation in a real nginx, without modifying release objects.

The test module relinks the configured build's objects with GNU ld wrappers.
Only calls originating in our module are intercepted, never nginx/OpenSSL's
own allocations. NGINX_BUILD_DIR must be the matching configured build tree.
"""
import os
from pathlib import Path
import re
import shlex
import socket
import ssl
import subprocess
import tempfile
import time
import unittest

from test_ja4 import ROOT, ParserHarness
from tls_support import TLSClient, free_port


class AllocationTests(ParserHarness):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name)
        version = subprocess.check_output([os.environ['NGINX_BINARY'], '-V'],
                                          stderr=subprocess.STDOUT, text=True)
        cls.have_quic = '--with-http_v3_module' in shlex.split(
            version.split('configure arguments: ', 1)[1])
        build = Path(os.environ.get('NGINX_BUILD_DIR', ROOT / 'build')).resolve()
        makefile = (build / 'objs/Makefile').read_text().replace('\\\n', ' ')
        objects = re.search(r'^objs/ngx_http_ja4_module\.so:\s*([^\n]+)',
                            makefile, re.MULTILINE)
        if objects is None:
            raise RuntimeError('Cannot find JA4 module objects in nginx Makefile')
        cls.module = cls.root / 'allocation-test.so'
        helper = cls.root / 'allocation-test.mk'
        helper.write_text(f'''
include objs/Makefile
.PHONY: ja4_allocation_test
ja4_allocation_test: {objects[1]}
\t$(CC) $(CFLAGS) -fPIC $(ALL_INCS) -c "{ROOT / 'tests/alloc_fail.c'}" -o "{cls.root / 'wrapper.o'}"
\t$(LINK) -shared -o "{cls.module}" $^ "{cls.root / 'wrapper.o'}" $(JA4_TEST_LIBS) -Wl,--wrap=malloc,--wrap=free,--wrap=ngx_pcalloc,--wrap=ngx_pnalloc,--wrap=SSL_client_hello_get1_extensions_present,--wrap=CRYPTO_free
''')
        subprocess.run(['make', '-f', str(helper), 'ja4_allocation_test',
                        'JA4_TEST_LIBS=' + os.environ.get('JA4_OPENSSL_LIBS', '-lssl -lcrypto')],
                       cwd=build, check=True)
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048',
                        '-nodes', '-keyout', str(cls.root / 'key.pem'),
                        '-out', str(cls.root / 'cert.pem'), '-days', '1',
                        '-subj', '/CN=localhost'], check=True, capture_output=True)

    def run_failure(self, failure, version, quic=False):
        with tempfile.TemporaryDirectory(dir=self.root) as directory:
            root = Path(directory)
            (root / 'logs').mkdir()
            port = free_port()
            trace = root / 'allocations.log'
            config = root / 'nginx.conf'
            quic_listen = f'listen 127.0.0.1:{port} quic;' if quic else ''
            config.write_text(f'''
                load_module "{self.module}";
                daemon off;
                master_process off;
                env JA4_TEST_TRACE;
                env JA4_TEST_FAIL_AT;
                pid "{root}/nginx.pid";
                error_log "{root}/error.log" notice;
                events {{ worker_connections 64; }}
                http {{
                    access_log off;
                    server {{
                        listen 127.0.0.1:{port} ssl;
                        {quic_listen}
                        ssl_protocols TLSv1.2 TLSv1.3;
                        ssl_certificate "{self.root}/cert.pem";
                        ssl_certificate_key "{self.root}/key.pem";
                        add_header X-JA4 "[$ja4]";
                        add_header X-JA4-RAW "[$ja4_raw]";
                        location / {{ return 200 "ok\\n"; }}
                    }}
                }}
            ''')
            env = dict(os.environ, JA4_TEST_TRACE=str(trace),
                       JA4_TEST_FAIL_AT=str(failure))
            process = subprocess.Popen([str(Path(os.environ['NGINX_BINARY']).resolve()),
                                        '-p', str(root), '-c', str(config)], env=env)
            try:
                deadline = time.monotonic() + 5
                while True:
                    if process.poll() is not None:
                        self.fail((root / 'error.log').read_text())
                    try:
                        with socket.create_connection(('127.0.0.1', port), timeout=.1):
                            break
                    except OSError:
                        if time.monotonic() >= deadline:
                            self.fail('nginx did not start')
                        time.sleep(.02)
                if quic:
                    from quic_support import fetch
                    for failing in (True, False):
                        hello, replies, _ = fetch(port)
                        expected = ('[]', '[]') if failing else tuple(
                            '[q' + value[1:] + ']' for value in self.compute(hello))
                        for headers, body in replies:
                            self.assertEqual(headers[':status'], '200')
                            self.assertEqual(body, b'ok\n')
                            self.assertEqual((headers['x-ja4'], headers['x-ja4-raw']), expected)
                else:
                    self.check_tcp_failure(port, version)
            finally:
                process.terminate()
                try:
                    code = process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                    raise
            self.assertEqual(code, 0, (root / 'error.log').read_text())
            events = trace.read_text().splitlines()
            self.assertEqual(sum(line.startswith('fail ') for line in events), 1)
            live = set()
            for line in events:
                event, pointer = line.split()
                if event == 'alloc':
                    self.assertNotIn(pointer, live)
                    live.add(pointer)
                elif event == 'free':
                    self.assertIn(pointer, live, 'unowned or double free')
                    live.remove(pointer)
            self.assertEqual(live, set(), 'parser allocation leaked')

    def check_tcp_failure(self, port, version):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        context.minimum_version = context.maximum_version = version
        # The failing connection must still serve requests and keepalive.
        # A subsequent connection must recover and expose correct values.
        for failing in (True, False):
            client = TLSClient(context, port)
            try:
                expected = ('[]', '[]') if failing else tuple(
                    '[' + value + ']' for value in self.compute(client.client_hello()))
                for _ in range(2):
                    status, headers, body = client.request()
                    self.assertIn('200', status)
                    self.assertEqual(body, b'ok\n')
                    self.assertEqual((headers['x-ja4'], headers['x-ja4-raw']), expected)
            finally:
                client.close()

    def test_each_allocation_failure(self):
        # Result pool allocation, three parser ID arrays, parser raw string,
        # and the pool copy of the raw string, in allocation order.
        for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
            for failure in range(1, 7):
                with self.subTest(version=version.name, allocation=failure):
                    self.run_failure(failure, version)

    def test_each_quic_allocation_failure(self):
        if not self.have_quic:
            self.skipTest('Packaged nginx has no HTTP/3')
        # Compatibility capture additionally allocates an extension-type list
        # through OpenSSL and a reconstructed ClientHello. The binary contains
        # exactly one capture path, so count its direct accessor reference.
        symbols = subprocess.check_output(['nm', '-D', os.environ['JA4_MODULE']], text=True)
        count = 8 if 'SSL_client_hello_get1_extensions_present' in symbols else 6
        for failure in range(1, count + 1):
            with self.subTest(allocation=failure):
                self.run_failure(failure, ssl.TLSVersion.TLSv1_3, quic=True)


if __name__ == '__main__':
    unittest.main()
