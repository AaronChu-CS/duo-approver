"""Test-only native host with a local HTTPS Duo fixture. Never reads real enrollment."""
import base64
import http.server
import json
from pathlib import Path
import ssl
import sys
import tempfile
import threading
import urllib.parse
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import duo_local as duo


def main():
    scenario = sys.argv[1]
    audit_path = Path(sys.argv[2])
    host = 'api-fixture.duosecurity.com'
    audit = {'get': 0, 'post': 0, 'verified_signatures': 0, 'approved': 0}
    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        key = directory / 'device.pem'
        public = directory / 'public.pem'
        cert = directory / 'server.pem'
        server_key = directory / 'server.key'
        config = directory / 'certificate.cnf'
        config.write_text('[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n'
                          '[dn]\nCN=localhost\n[ext]\nsubjectAltName=DNS:localhost\n'
                          'basicConstraints=critical,CA:TRUE\n')
        duo.openssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                    '-keyout', str(server_key), '-out', str(cert), '-config', str(config))

        class Server(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def reply(self, code, response):
                data = json.dumps(response).encode()
                self.send_response(code)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def handle_api(self):
                try:
                    parsed = urllib.parse.urlsplit(self.path)
                    raw = parsed.query if self.command == 'GET' else self.rfile.read(int(self.headers['Content-Length'])).decode()
                    fields = urllib.parse.parse_qs(raw, strict_parsing=True)
                    if parsed.path == '/push/v2/activation/FAKECODE':
                        assert self.command == 'POST'
                        # The client now presents a complete Duo Mobile Android
                        # profile (see ENROLL_DEVICE_PROFILE) so a device policy
                        # accepts enrollment; assert the required core fields plus
                        # the full profile is present and well-formed.
                        assert {'customer_protocol', 'pubkey', 'pkpush'} <= set(fields)
                        assert fields['customer_protocol'] == ['1']
                        assert fields['pkpush'] == ['rsa-sha512']
                        assert fields['platform'] == ['Android']
                        assert fields['model'] == ['Cheetah']
                        assert fields['manufacturer'] == ['Google']
                        assert fields['app_version'] == ['4.124.0']
                        assert fields['full_disk_encryption'] == ['true']
                        assert fields['passcode_status'] == ['true']
                        public.write_text(fields['pubkey'][0])
                        audit['enrolled'] = True
                        return self.reply(200, {'stat': 'OK', 'response': {'akey': 'ACCOUNT', 'pkey': 'DEVICE'}})
                    canonical = '\n'.join([self.headers['x-duo-date'], self.command, host, parsed.path,
                        urllib.parse.urlencode(sorted((k, v[0]) for k, v in fields.items()))])
                    identity = base64.b64decode(self.headers['Authorization'].split()[1]).decode()
                    device, signature = identity.split(':')
                    assert device == 'DEVICE' and fields['akey'] == ['ACCOUNT']
                    signature_file = directory / 'signature.bin'
                    signature_file.write_bytes(base64.b64decode(signature))
                    duo.openssl('dgst', '-sha512', '-verify', str(public), '-signature', str(signature_file),
                                data=canonical.encode())
                    audit['verified_signatures'] += 1
                    if self.command == 'GET':
                        audit['get'] += 1
                        assert parsed.path == '/push/v2/device/transactions'
                        if scenario == 'expired-enrollment':
                            return self.reply(401, {'stat': 'FAIL'})
                        transaction = {'urgid': 'transaction123'}
                        if scenario != 'ordinary':
                            transaction['step_up_code_info'] = {'num_digits': 3}
                        transactions = [transaction, {'urgid': 'another'}] if scenario == 'ambiguous' else [transaction]
                        return self.reply(200, {'stat': 'OK', 'response': {'transactions': transactions}})
                    audit['post'] += 1
                    assert parsed.path == '/push/v2/device/transactions/transaction123'
                    assert fields['answer'] == ['approve'] and fields['txId'] == ['transaction123']
                    if scenario == 'ordinary':
                        assert 'step_up_code' not in fields
                    else:
                        assert fields['step_up_code'] == ['007']
                    if scenario == 'rejected-code':
                        return self.reply(400, {'stat': 'FAIL'})
                    audit['approved'] += 1
                    self.reply(200, {'stat': 'OK', 'response': {}})
                except Exception:
                    audit['server_error'] = True
                    self.reply(500, {'stat': 'FAIL'})

            do_GET = handle_api
            do_POST = handle_api

        server = http.server.HTTPServer(('127.0.0.1', 0), Server)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, server_key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        # Test-only destination rewrite. Production has no endpoint override.
        trusted = ssl.create_default_context(cafile=str(cert))
        opener = urllib.request.build_opener(duo.NoRedirect, urllib.request.ProxyHandler({}),
                                             urllib.request.HTTPSHandler(context=trusted))

        class FixtureTransport:
            def open(self, request, timeout):
                original = urllib.parse.urlsplit(request.full_url)
                assert original.hostname == host
                url = f'https://localhost:{server.server_port}' + original.path
                if original.query:
                    url += '?' + original.query
                forwarded = urllib.request.Request(url, data=request.data, method=request.method,
                                                   headers=dict(request.header_items()))
                return opener.open(forwarded, timeout=timeout)

        duo.secure_opener = lambda: FixtureTransport()
        try:
            # Exercise real key generation, activation POST, and credential persistence as well.
            encoded = base64.b64encode(host.encode()).decode().rstrip('=')
            duo.getpass.getpass = lambda _: 'FAKECODE-' + encoded
            from contextlib import redirect_stdout
            import io
            with redirect_stdout(io.StringIO()):
                duo.enroll(directory)
            # Run the actual native-host framing, Client, signer, HTTP encoding and error handling.
            duo.native_host(directory)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)
            audit_path.write_text(json.dumps(audit))


if __name__ == '__main__':
    main()
