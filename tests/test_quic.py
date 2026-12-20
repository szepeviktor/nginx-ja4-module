"""Real HTTP/3 coverage, or an explicit negative check for builds without it.

JA4_EXPECT_QUIC=none|compat|native makes the release matrix fail on unexpected
capabilities. HTTP/3 targets require aioquic; missing dependencies are errors.
"""
import os
from pathlib import Path
import shlex
import socket
import subprocess
import time
import unittest

from test_ja4 import ParserHarness
from tls_support import TLSClient, TLSChecks, free_port

MISMATCH_WARNING = 'JA4 HTTP/3 capture disabled'


class QuicTests(ParserHarness):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name)
        cls.binary = str(Path(os.environ['NGINX_BINARY']).resolve())
        cls.module = str(Path(os.environ['JA4_MODULE']).resolve())
        version = subprocess.check_output([cls.binary, '-V'], stderr=subprocess.STDOUT,
                                          text=True)
        cls.have_quic = '--with-http_v3_module' in shlex.split(
            version.split('configure arguments: ', 1)[1])
        cls.expected = os.environ.get('JA4_EXPECT_QUIC')
        if cls.expected not in (None, 'none', 'compat', 'native'):
            raise RuntimeError('Invalid JA4_EXPECT_QUIC')
        if cls.expected is not None and cls.have_quic != (cls.expected != 'none'):
            raise RuntimeError('Packaged nginx HTTP/3 capability differs from the CI matrix')
        if cls.have_quic:
            from quic_support import fetch
            cls.fetch = staticmethod(fetch)
        cls.port = free_port()
        (cls.root / 'logs').mkdir()
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048',
                        '-nodes', '-keyout', str(cls.root / 'key.pem'),
                        '-out', str(cls.root / 'cert.pem'), '-days', '1',
                        '-subj', '/CN=localhost'], check=True, capture_output=True)
        servers = ''
        for host, label in [('localhost', 'first'), ('second.local', 'second')]:
            servers += f'''
                server {{
                    listen 127.0.0.1:{cls.port} ssl;
                    listen 127.0.0.1:{cls.port} quic;
                    server_name {host};
                    ssl_protocols TLSv1.2 TLSv1.3;
                    ssl_certificate "{cls.root}/cert.pem";
                    ssl_certificate_key "{cls.root}/key.pem";
                    ssl_session_cache shared:ja4quic:1m;
                    add_header X-JA4 "[$ja4]";
                    add_header X-JA4-RAW "[$ja4_raw]";
                    add_header X-Vhost {label};
                    add_header X-SNI "[$ssl_server_name]";
                    location / {{ return 200 "ok\\n"; }}
                }}
            '''
        cls.config = cls.root / 'nginx.conf'
        cls.config.write_text(f'''
            load_module "{cls.module}";
            daemon off;
            master_process off;
            pid "{cls.root}/nginx.pid";
            error_log "{cls.root}/error.log" notice;
            events {{ worker_connections 64; }}
            http {{ access_log off; {servers} }}
        ''')
        cls.command = [cls.binary, '-p', str(cls.root), '-c', str(cls.config)]
        if not cls.have_quic:
            return
        cls.process = subprocess.Popen(cls.command)
        cls.addClassCleanup(cls.stop)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if cls.process.poll() is not None:
                raise RuntimeError((cls.root / 'error.log').read_text())
            try:
                with socket.create_connection(('127.0.0.1', cls.port), timeout=.1):
                    return
            except OSError:
                time.sleep(.02)
        raise RuntimeError('nginx did not start')

    @classmethod
    def stop(cls):
        cls.process.terminate()
        try:
            code = cls.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            cls.process.kill()
            cls.process.wait()
            raise
        if code != 0:
            raise AssertionError(f'nginx exited with {code}')

    def require_quic(self):
        if not self.have_quic:
            self.skipTest('Packaged nginx has no HTTP/3; negative capability test covers it')

    def test_build_capability(self):
        symbols = subprocess.check_output(['nm', '-D', self.module], text=True)
        compatibility = 'BIO_set_callback_ex' in symbols
        if self.expected is not None:
            self.assertEqual(compatibility, self.expected == 'compat',
                             'Module was compiled for the wrong QUIC capture path')
        check = subprocess.run(self.command + ['-t'], capture_output=True, text=True)
        if self.have_quic:
            self.assertEqual(check.returncode, 0, check.stderr)
            self.assertNotIn(MISMATCH_WARNING, check.stderr)
        else:
            self.assertNotEqual(check.returncode, 0)
            self.assertRegex(check.stderr, r'invalid parameter "quic"|'
                             r'the "quic" parameter requires ngx_http_v3_module')

    @unittest.skipUnless(os.environ.get('JA4_NO_QUIC_MODULE'),
                         'Requires a second module built without HTTP/3')
    def test_mismatched_module_warning(self):
        self.assertTrue(self.have_quic)
        module = Path(os.environ['JA4_NO_QUIC_MODULE']).resolve()
        config = self.root / 'mismatch.conf'
        contents = self.config.read_text().replace(self.module, str(module))
        for quic in (True, False):
            with self.subTest(quic=quic):
                config.write_text(contents if quic else contents.replace(
                    f'listen 127.0.0.1:{self.port} quic;', ''))
                check = subprocess.run([self.binary, '-p', str(self.root),
                                        '-c', str(config), '-t'],
                                       capture_output=True, text=True)
                self.assertEqual(check.returncode, 0, check.stderr)
                self.assertEqual(check.stderr.count(MISMATCH_WARNING),
                                 1 if quic else 0, check.stderr)
                if quic:
                    self.assertIn('--with-http_v3_module', check.stderr)

    def assert_replies(self, hello, replies, flag='d', vhost='first'):
        expected = tuple('[q' + value[1:] + ']' for value in self.compute(hello))
        self.assertEqual(expected[0][4], flag)
        for headers, body in replies:
            self.assertEqual(headers[':status'], '200')
            self.assertEqual(body, b'ok\n')
            self.assertEqual((headers['x-ja4'], headers['x-ja4-raw']), expected)
            self.assertEqual(headers['x-vhost'], vhost)
            sni = 'second.local' if vhost == 'second' else 'localhost'
            self.assertEqual(headers['x-sni'], '[' + (sni if flag == 'd' else '') + ']')

    def test_sni_no_sni_and_multiple_streams(self):
        self.require_quic()
        for host, flag, vhost in [('localhost', 'd', 'first'),
                                  ('second.local', 'd', 'second'),
                                  (None, 'i', 'first')]:
            with self.subTest(host=host):
                hello, replies, _ = self.fetch(self.port, hostname=host)
                self.assert_replies(hello, replies, flag, vhost)

    def test_unrecognized_extensions(self):
        self.require_quic()
        # ALPS and a private-use extension must survive capture, even when
        # OpenSSL doesn't recognize them. GREASE must still be filtered.
        for size in (0, 4096):
            with self.subTest(padding=size):
                hello, replies, _ = self.fetch(self.port, extra_extensions=[
                    (0x0a0a, b''), (0xff02, bytes(size)),
                    (0x44cd, b'\x00\x03\x02h3'),
                ])
                if size:
                    self.assertGreater(len(hello), 1200)
                self.assert_replies(hello, replies)
                raw = replies[0][0]['x-ja4-raw']
                self.assertIn('44cd', raw)
                self.assertIn('ff02', raw)
                self.assertNotIn('0a0a', raw)

    def test_session_resumption(self):
        self.require_quic()
        tickets = []
        hello, replies, _ = self.fetch(self.port, tickets=tickets)
        self.assert_replies(hello, replies)
        self.assertTrue(tickets, 'nginx must issue a session ticket')
        hello, replies, resumed = self.fetch(self.port, ticket=tickets[-1])
        self.assertTrue(resumed)
        self.assert_replies(hello, replies)

    def test_tcp_on_the_same_listener(self):
        self.require_quic()
        client = TLSClient(TLSChecks().context(), self.port)
        try:
            expected = tuple('[' + value + ']' for value in self.compute(client.client_hello()))
            for _ in range(2):
                _, headers, _ = client.request()
                self.assertEqual((headers['x-ja4'], headers['x-ja4-raw']), expected)
                self.assertTrue(headers['x-ja4'].startswith('[t'))
        finally:
            client.close()


if __name__ == '__main__':
    unittest.main()
