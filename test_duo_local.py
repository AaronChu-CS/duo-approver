import base64
import json
import io
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from unittest.mock import Mock
from contextlib import nullcontext

import duo_local as duo


class ClientTests(unittest.TestCase):
    def test_api_error_reports_parameter_without_exposing_values(self):
        for field in ['platform', ['platform'], 'sensitive-value']:
            body = io.BytesIO(json.dumps({'code': 40002, 'message': 'secret-activation-value',
                                         'message_detail': field}).encode())
            error = duo.urllib.error.HTTPError('https://api-example.duosecurity.com/private',
                                               400, 'Bad Request', {}, body)
            opener = Mock()
            opener.open.side_effect = error
            with patch.object(duo, 'secure_opener', return_value=opener):
                with self.assertRaises(duo.ClientError) as raised:
                    duo.request('api-example.duosecurity.com', 'POST', '/private', {})
            text = str(raised.exception)
            self.assertIn('40002', text)
            self.assertNotIn('secret-activation-value', text)
            self.assertNotIn('sensitive-value', text)
            self.assertEqual('parameter platform' in text, field in ('platform', ['platform']))

    def test_completed_enrollment_cannot_be_overwritten(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            existing = json.dumps(dict(host='api-test.duosecurity.com', akey='A', pkey='P'))
            (directory / 'device.json').write_text(existing)
            with patch.object(duo, 'decode_qr') as decode:
                with self.assertRaises(duo.ClientError):
                    duo.enroll(directory, Path('/tmp/unused.png'))
            decode.assert_not_called()
            self.assertEqual((directory / 'device.json').read_text(), existing)

    def test_corrupt_key_recovered_after_interruption(self):
        with tempfile.TemporaryDirectory() as temp:
            key = Path(temp) / 'device.pem'
            key.write_bytes(b'invalid')
            with patch.object(duo, 'openssl', side_effect=duo.ClientError()) as check:
                with self.assertRaisesRegex(duo.ClientError, 'remove device.pem'):
                    duo.enrollment_public_key(key)
            check.assert_called_once_with('rsa', '-in', str(key), '-check', '-noout')
            with self.assertRaisesRegex(duo.ClientError, 'remove device.pem'):
                duo.enrollment_public_key(key)
            self.assertEqual(key.read_bytes(), b'invalid')
            key.write_bytes(b'')
            public = duo.enrollment_public_key(key)
            self.assertEqual(duo.enrollment_public_key(key), public)
            self.assertEqual(key.stat().st_mode & 0o777, 0o600)

    def test_failed_enrollment_can_retry_without_replacing_key(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            duo.openssl('genrsa', '-out', str(directory / 'device.pem'), '2048')
            (directory / 'device.json').write_text('{')
            original = (directory / 'device.pem').read_bytes()
            with patch.object(duo, 'decode_qr', return_value='placeholder'), \
                 patch.object(duo, 'resolve_activation', return_value=('TEST', 'api-example.duosecurity.com')), \
                 patch.object(duo, 'request', return_value={'akey': 'A', 'pkey': 'P'}) as request:
                duo.enroll(directory, Path('/tmp/example.png'))
            fields = request.call_args.args[3]
            # A complete Duo Mobile profile is sent so deployments with a device
            # policy accept the enrollment (Duo 40002 otherwise).
            self.assertEqual(fields['platform'], 'Android')
            self.assertEqual(fields['model'], 'Cheetah')
            self.assertEqual(fields['manufacturer'], 'Google')
            self.assertEqual(fields['app_version'], '4.124.0')
            self.assertEqual(fields['full_disk_encryption'], 'true')
            self.assertEqual(fields['pkpush'], 'rsa-sha512')
            self.assertEqual(fields['passcode_status'], 'true')
            self.assertEqual((directory / 'device.pem').read_bytes(), original)
            self.assertEqual((directory / 'device.pem').stat().st_mode & 0o777, 0o600)
            self.assertEqual(json.loads((directory / 'device.json').read_text())['pkey'], 'P')

    def test_invalid_activation_keys_never_published(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            with patch.object(duo, 'decode_qr'), patch.object(
                    duo, 'resolve_activation', return_value=('fixture', 'api-test.duosecurity.com')), patch.object(
                    duo, 'enrollment_public_key'), patch.object(
                    duo, 'request', return_value={'akey': 'A', 'pkey': 'invalid!'}):
                with self.assertRaises(duo.ClientError):
                    duo.enroll(directory, Path('fixture'))
            self.assertFalse((directory / 'device.json').exists())

    def test_failed_status_write_preserves_previous_result(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            duo.save_status(directory, {'ok': True}, 'push')
            path = directory / 'last-result.json'
            before = path.read_bytes()
            with patch.object(duo.json, 'dump', side_effect=OSError), self.assertRaises(OSError):
                duo.save_status(directory, {'ok': False}, 'verify')
            self.assertEqual(path.read_bytes(), before)

    def test_interrupted_metadata_write_preserves_old_file(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            path = directory / 'device.json'
            path.write_text('{')
            with patch.object(duo, 'decode_qr'), patch.object(
                    duo, 'resolve_activation', return_value=('fixture', 'api-test.duosecurity.com')), patch.object(
                    duo, 'enrollment_public_key'), patch.object(
                    duo, 'request', return_value={'akey': 'A', 'pkey': 'P'}), patch.object(
                    duo.json, 'dump', side_effect=KeyboardInterrupt):
                with self.assertRaises(KeyboardInterrupt):
                    duo.enroll(directory, Path('fixture'))
            self.assertEqual(path.read_text(), '{')

    def test_alarm_raises_and_is_disarmed(self):
        with tempfile.TemporaryDirectory() as temp:
            args = ['duo_local', '--state-dir', temp, 'run', '--max-seconds', '5']
            for expire in (True, False):
                def run(*args):
                    if expire:
                        duo.signal.raise_signal(duo.signal.SIGALRM)
                previous = duo.signal.getsignal(duo.signal.SIGALRM)
                with patch.object(duo.sys, 'argv', args), patch.object(duo, 'Client'), patch.object(
                        duo, 'run', side_effect=run), patch.object(duo.signal, 'alarm') as alarm:
                    self.assertEqual(duo.main(), int(expire))
                self.assertEqual([call.args for call in alarm.call_args_list], [(5,), (0,)])
                self.assertEqual(duo.signal.getsignal(duo.signal.SIGALRM), previous)

    def test_browser_ordinary_push_and_verified_transition(self):
        client = Mock(host='api-example.duosecurity.com')
        message = {'action': 'push', 'host': client.host}
        transaction = {'urgid': 'ordinary'}
        client.transactions.return_value = [transaction]
        self.assertEqual(duo.approve_browser_code(client, message), {'ok': True})
        client.approve.assert_called_once_with(transaction)
        client.approve.reset_mock()
        client.transactions.return_value = [{'urgid': 'verified', 'step_up_code_info': {'num_digits': 3}}]
        result = duo.approve_browser_code(client, message)
        self.assertTrue(result['needs_code'])
        client.approve.assert_not_called()

    def test_lock_and_status_do_not_expose_credentials(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            with duo.approval_lock(directory):
                with self.assertRaises(duo.ClientError):
                    with duo.approval_lock(directory):
                        pass
            with duo.approval_lock(directory):
                pass
            duo.save_status(directory, {'ok': True, 'code': 'secret', 'akey': 'secret'}, 'verify')
            saved = (directory / 'last-result.json').read_text()
            self.assertNotIn('secret', saved)
            self.assertEqual((directory / 'last-result.json').stat().st_mode & 0o777, 0o600)

    def test_multiple_requests_stop_terminal_approval(self):
        client = Mock()
        client.transactions.return_value = [{'urgid': 'one'}, {'urgid': 'two'}]
        with self.assertRaises(duo.ClientError):
            duo.run(client, 10, True)
        client.approve.assert_not_called()

    def test_malformed_transactions_fail_cleanly(self):
        client = object.__new__(duo.Client)
        for transactions in [[None], [{'urgid': []}], [{'urgid': '../other'}]]:
            client.call = Mock(return_value={'transactions': transactions})
            with self.assertRaises(duo.ClientError):
                client.transactions()

    def test_https_activation_resolution(self):
        encoded = base64.b64encode(b'api-example.duosecurity.com').decode().rstrip('=')
        link = 'duo://ABC123-' + encoded
        response = Mock()
        response.__enter__ = Mock(return_value=response)
        response.__exit__ = Mock(return_value=False)
        response.read.return_value = ('<a href="' + link + '">Activate</a>').encode()
        opener = Mock()
        opener.open.return_value = response
        with patch.object(duo, 'secure_opener', return_value=opener):
            self.assertEqual(duo.resolve_activation('https://m-example.duosecurity.com/activate/ABC123'),
                             ('ABC123', 'api-example.duosecurity.com'))
            response.read.return_value = b'<p>Expired</p>'
            with self.assertRaises(duo.ClientError):
                duo.resolve_activation('https://m-example.duosecurity.com/activate/ABC123')
        for url in ['https://evil.test/activate/ABC', 'https://m-example.duosecurity.com.evil.test/activate/ABC',
                    'https://m-example.duosecurity.com/activate/ABC?redirect=evil']:
            with self.assertRaises(duo.ClientError):
                duo.resolve_activation(url)

    def test_qr_decode_output_is_captured(self):
        with patch.object(duo.subprocess, 'run', return_value=Mock(returncode=0, stdout='secret\n')) as run:
            self.assertEqual(duo.decode_qr(Path('/tmp/example.png')), 'secret')
            self.assertTrue(run.call_args.kwargs['capture_output'])
        with patch.object(duo.subprocess, 'run', return_value=Mock(returncode=1, stdout='')):
            with self.assertRaises(duo.ClientError):
                duo.decode_qr(Path('/tmp/example.png'))

    def test_verified_approval_payload_and_missing_code(self):
        client = object.__new__(duo.Client)
        client.call = Mock(return_value={})
        transaction = {'urgid': 'ABC123', 'step_up_code_info': {'num_digits': 6}}
        client.approve(transaction, '001 234')
        client.call.assert_called_once_with('POST', '/push/v2/device/transactions/ABC123',
            {'answer': 'approve', 'txId': 'ABC123', 'step_up_code': '001234'})
        client.call.reset_mock()
        for code in [None, '123', '１２３４５６', '123abc']:
            with self.assertRaises(duo.ClientError):
                client.approve(transaction, code)
        client.call.assert_not_called()

    def test_verified_signature_includes_code(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            duo.openssl('genrsa', '-out', str(directory / 'device.pem'), '2048')
            (directory / 'device.json').write_text(json.dumps({
                'host': 'api-example.duosecurity.com', 'akey': 'A', 'pkey': 'P'}))
            with patch.object(duo, 'request', return_value={}) as request:
                duo.Client(directory).approve({'urgid': 'X', 'step_up_code_info': {'num_digits': 3}}, '007')
            host, method, path, fields, headers = request.call_args.args
            self.assertEqual(fields['step_up_code'], '007')
            public = directory / 'public.pem'
            public.write_bytes(duo.openssl('rsa', '-in', str(directory / 'device.pem'), '-pubout'))
            auth = base64.b64decode(headers['Authorization'].split()[1]).decode()
            signature = directory / 'signature'
            signature.write_bytes(base64.b64decode(auth.split(':')[1]))
            canonical = '\n'.join([headers['x-duo-date'], method, host, path,
                                   duo.urllib.parse.urlencode(sorted(fields.items()))])
            self.assertIn('step_up_code=007', canonical)
            duo.openssl('dgst', '-sha512', '-verify', str(public), '-signature', str(signature),
                        data=canonical.encode())

    def test_browser_matching_and_ambiguity(self):
        client = Mock(host='api-example.duosecurity.com')
        transaction = {'urgid': 'ABC', 'step_up_code_info': {'num_digits': 3}}
        message = {'action': 'verify', 'host': client.host, 'code': '007'}
        client.transactions.return_value = [transaction]
        self.assertEqual(duo.approve_browser_code(client, message), {'ok': True})
        client.approve.assert_called_once_with(transaction, '007')
        for pending in [[], [transaction], [transaction, transaction], [{'urgid': 'ordinary'}],
                        [{'urgid': 'bad', 'step_up_code_info': {'num_digits': 9}}]]:
            client.approve.reset_mock()
            client.transactions.return_value = pending
            with self.assertRaises(duo.ClientError):
                duo.approve_browser_code(client, message, timeout=0)
            client.approve.assert_not_called()
        client.transactions.reset_mock()
        with self.assertRaises(duo.ClientError):
            duo.approve_browser_code(client, {**message, 'host': 'api-other.duosecurity.com'})
        client.transactions.assert_not_called()

    def test_manual_verified_prompt(self):
        client = Mock()
        transaction = {'urgid': 'X', 'step_up_code_info': {'num_digits': 3}}
        client.transactions.return_value = [transaction]
        with patch.object(duo.getpass, 'getpass', return_value='007'):
            duo.run(client, 10, True)
        client.approve.assert_called_once_with(transaction, '007')

    def test_native_message_framing_and_failure(self):
        message = json.dumps({'action': 'verify', 'host': 'api-example.duosecurity.com', 'code': '007'}).encode()
        for payload, success in [(duo.struct.pack('=I', len(message)) + message, True),
                                 (b'\x01', False), (duo.struct.pack('=I', 5000), False),
                                 (duo.struct.pack('=I', 4) + b'bad!', False)]:
            output = io.BytesIO()
            with patch.object(duo.sys, 'stdin', Mock(buffer=io.BytesIO(payload))), \
                 patch.object(duo.sys, 'stdout', Mock(buffer=output)), \
                 patch.object(duo, 'Client'), \
                 patch.object(duo, 'approval_lock', return_value=nullcontext()), \
                 patch.object(duo, 'save_status'), \
                 patch.object(duo, 'approve_browser_code', return_value={'ok': True}) as approve:
                duo.native_host(Path('/unused'))
            encoded = output.getvalue()
            self.assertEqual(duo.struct.unpack('=I', encoded[:4])[0], len(encoded[4:]))
            result = json.loads(encoded[4:])
            self.assertEqual(result['ok'], success)
            self.assertNotIn('007', encoded.decode(errors='replace'))
            if not success:
                approve.assert_not_called()

    def test_not_ok_status_written_at_most_once(self):
        # A not-ok (needs-code) response whose in-lock diagnostic write fails must
        # NOT be retried unlocked (that could overwrite a newer process's result).
        message = json.dumps({'action': 'verify', 'host': 'api-example.duosecurity.com',
                              'code': '007'}).encode()
        payload = duo.struct.pack('=I', len(message)) + message
        with patch.object(duo.sys, 'stdin', Mock(buffer=io.BytesIO(payload))), \
             patch.object(duo.sys, 'stdout', Mock(buffer=io.BytesIO())), \
             patch.object(duo, 'Client'), \
             patch.object(duo, 'approval_lock', return_value=nullcontext()), \
             patch.object(duo, 'approve_browser_code',
                          return_value={'ok': False, 'error': 'needs code'}), \
             patch.object(duo, 'save_status', side_effect=OSError('disk full')) as save:
            duo.native_host(Path('/unused'))
        save.assert_called_once()

    def test_installed_launcher_runs_with_chrome_arguments(self):
        with tempfile.TemporaryDirectory() as temp:
            home = Path(temp)
            directory = home / 'state with spaces'
            directory.mkdir()
            (directory / 'device.json').write_text(json.dumps({
                'host': 'api-example.duosecurity.com', 'akey': 'A', 'pkey': 'P'}))
            (directory / 'device.pem').write_text('Not used for this local-only check')
            with patch.object(duo.Path, 'home', return_value=home):
                duo.install_chrome(directory, 'a' * 32)
            manifest = json.loads((home / 'Library/Application Support/Google/Chrome/NativeMessagingHosts' /
                                   (duo.NATIVE_HOST + '.json')).read_text())
            self.assertEqual(manifest['allowed_origins'], ['chrome-extension://' + 'a' * 32 + '/'])
            result = subprocess.run([manifest['path'], manifest['allowed_origins'][0]],
                                    input=duo.struct.pack('=I', 2) + b'{}', capture_output=True)
            self.assertEqual(result.returncode, 0)
            self.assertFalse(json.loads(result.stdout[4:])['ok'])
            self.assertEqual(duo.struct.unpack('=I', result.stdout[:4])[0], len(result.stdout[4:]))

    def test_activation_and_host_restrictions(self):
        encoded = base64.b64encode(b'api-example.duosecurity.com').decode().rstrip('=')
        self.assertEqual(duo.parse_activation('duo://activation/ABC123-' + encoded),
                         ('ABC123', 'api-example.duosecurity.com'))
        for host in ['localhost', 'api-example.duosecurity.com.evil.test',
                     'api-example.duosecurity.com/path', 'user@api-example.duosecurity.com']:
            with self.assertRaises(duo.ClientError):
                duo.validate_host(host)

    def test_signed_request_verifies_and_uses_same_parameters(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            duo.openssl('genrsa', '-out', str(directory / 'device.pem'), '2048')
            (directory / 'device.json').write_text(json.dumps({
                'host': 'api-example.duosecurity.com', 'akey': 'ACCOUNT', 'pkey': 'DEVICE'}))
            public = directory / 'public.pem'
            public.write_bytes(duo.openssl('rsa', '-in', str(directory / 'device.pem'), '-pubout'))
            with patch.object(duo, 'request', return_value={}) as request:
                duo.Client(directory).approve({'urgid': 'transaction-123'})
            host, method, path, fields, headers = request.call_args.args
            auth = base64.b64decode(headers['Authorization'].split()[1]).decode()
            device, signature = auth.split(':')
            self.assertEqual(device, 'DEVICE')
            self.assertEqual(headers['txId'], 'transaction-123')
            self.assertEqual(fields['answer'], 'approve')
            canonical = '\n'.join([headers['x-duo-date'], method, host, path,
                                   duo.urllib.parse.urlencode(sorted(fields.items()))])
            signature_path = directory / 'signature'
            signature_path.write_bytes(base64.b64decode(signature))
            verified = subprocess.run(['openssl', 'dgst', '-sha512', '-verify', str(public),
                                       '-signature', str(signature_path)], input=canonical.encode(),
                                      capture_output=True)
            self.assertEqual(verified.returncode, 0)

    def test_once_and_api_failure(self):
        from unittest.mock import Mock
        client = Mock()
        client.transactions.return_value = [{'urgid': '123'}]
        duo.run(client, 10, True)
        client.approve.assert_called_once_with({'urgid': '123'})
        client.approve.side_effect = duo.ClientError('Rejected')
        with self.assertRaises(duo.ClientError):
            duo.run(client, 10, True)


if __name__ == '__main__':
    unittest.main()
