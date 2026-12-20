"""Reloading nginx into a configuration without the module must be safe.

nginx unloads a dynamic module when a reload no longer names it, while OpenSSL
keeps whatever callbacks the module registered process-wide. A callback left
pointing into the unloaded module is called on the next TLS connection that
closes, and takes the worker down with every connection it holds.

Supply NGINX_BINARY and JA4_MODULE paths.
"""
import os
from pathlib import Path
import signal
import shlex
import socket
import ssl
import subprocess
import tempfile
import time
import unittest

from tls_support import TLSClient, free_port


class ReloadTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / 'logs').mkdir()
        self.port = free_port()
        self.binary = str(Path(os.environ['NGINX_BINARY']).resolve())
        self.module = str(Path(os.environ['JA4_MODULE']).resolve())
        version = subprocess.check_output([self.binary, '-V'],
                                          stderr=subprocess.STDOUT, text=True)
        self.have_quic = '--with-http_v3_module' in shlex.split(
            version.split('configure arguments: ', 1)[1])
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048',
                        '-nodes', '-keyout', str(self.root / 'key.pem'),
                        '-out', str(self.root / 'cert.pem'), '-days', '1',
                        '-subj', '/CN=localhost'], check=True, capture_output=True)

    def configure(self, loaded):
        load = f'load_module "{self.module}";' if loaded else ''
        header = 'add_header X-JA4 "[$ja4]";' if loaded else 'add_header X-JA4 "[]";'
        quic = f'listen 127.0.0.1:{self.port} quic;' if self.have_quic else ''
        (self.root / 'nginx.conf').write_text(f'''
            {load}
            daemon off;
            worker_processes 1;
            pid "{self.root}/nginx.pid";
            error_log "{self.root}/error.log" notice;
            events {{ worker_connections 64; }}
            http {{
                access_log off;
                server {{
                    listen 127.0.0.1:{self.port} ssl;
                    {quic}
                    ssl_protocols TLSv1.2 TLSv1.3;
                    ssl_certificate "{self.root}/cert.pem";
                    ssl_certificate_key "{self.root}/key.pem";
                    {header}
                    location / {{ return 200 "ok\\n"; }}
                }}
            }}
        ''')

    def start(self):
        self.process = subprocess.Popen([self.binary, '-p', str(self.root), '-c',
                                         str(self.root / 'nginx.conf')])
        self.addCleanup(self.stop)
        for _ in range(100):
            try:
                with socket.create_connection(('127.0.0.1', self.port), timeout=.1):
                    return
            except OSError:
                time.sleep(.05)
        raise RuntimeError('nginx did not start')

    def stop(self):
        self.process.terminate()
        self.process.wait(timeout=5)

    def reload(self):
        self.process.send_signal(signal.SIGHUP)
        time.sleep(1)

    def fingerprint(self):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        client = TLSClient(context, self.port)
        try:
            return client.request()[1]['x-ja4'][1:-1]
        finally:
            client.close()

    def crashes(self):
        time.sleep(.5)
        return [line for line in (self.root / 'error.log').read_text().splitlines()
                if 'exited on signal' in line]

    def assert_quic(self, loaded):
        if self.have_quic:
            from quic_support import fetch
            _, replies, _ = fetch(self.port)
            for headers, body in replies:
                self.assertEqual(headers[':status'], '200')
                self.assertEqual(body, b'ok\n')
                if loaded:
                    self.assertTrue(headers['x-ja4'].startswith('[q13'))
                else:
                    self.assertEqual(headers['x-ja4'], '[]')

    def test_unloading_and_loading_again_by_reload(self):
        self.configure(loaded=True)
        self.start()
        self.assertTrue(self.fingerprint().startswith('t13'))
        self.assert_quic(loaded=True)

        self.configure(loaded=False)
        self.reload()
        for _ in range(3):
            self.assertEqual(self.fingerprint(), '')
        self.assert_quic(loaded=False)
        self.assertEqual(self.crashes(), [])

        self.configure(loaded=True)
        self.reload()
        for _ in range(3):
            self.assertTrue(self.fingerprint().startswith('t13'))
        self.assert_quic(loaded=True)
        self.assertEqual(self.crashes(), [])


if __name__ == '__main__':
    unittest.main()
