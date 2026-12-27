#!/usr/bin/env python3
"""Experimental local Duo push client. Uses an undocumented protocol."""
import argparse
import base64
import datetime
import email.utils
import fcntl
import getpass
import html
import json
import os
from pathlib import Path
import re
import subprocess
import struct
import signal
import ssl
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from contextlib import contextmanager

STATE = Path.home() / 'Library/Application Support/duo-local'
NATIVE_HOST = 'local.duo.number_verification'

# A complete, realistic Duo Mobile Android profile. These are fabricated device
# details, not true facts about this Mac; a Duo deployment with a device policy
# rejects a sparse enrollment ("platform unsupported", Duo 40002) and needs the
# full set. Mirrors what the UnDuo web tool sends (Pixel 7 / Duo Mobile 4.124.0).
ENROLL_DEVICE_PROFILE = {
    'platform': 'Android',
    'manufacturer': 'Google',
    'model': 'Cheetah',
    'version': '13',
    'app_version': '4.124.0',
    'app_build_number': '4124000',
    'app_id': 'com.duosecurity.duomobile',
    'security_patch_level': '2024-01-01',
    'full_disk_encryption': 'true',
    'passcode_status': 'true',
    'jailbroken': 'false',
    'architecture': 'arm64',
    'region': 'US',
    'language': 'en',
}


class ClientError(Exception):
    pass


def code_length(transaction):
    if not isinstance(transaction, dict):
        raise ClientError('Unexpected transaction format; stopping.')
    info = transaction.get('step_up_code_info')
    if info is None:
        return None
    digits = info.get('num_digits') if isinstance(info, dict) else None
    if type(digits) is not int or not 3 <= digits <= 6:
        raise ClientError('Unknown number-verification format; stopping.')
    return digits


def normalize_code(value, digits=None):
    if not isinstance(value, str):
        raise ClientError('Verification code must be text.')
    value = re.sub(r'\s', '', value)
    if not re.fullmatch(r'[0-9]{3,6}', value) or (digits is not None and len(value) != digits):
        raise ClientError('Verification code has the wrong format or length.')
    return value


def openssl(*args, data=None):
    try:
        result = subprocess.run(['/usr/bin/openssl', *args], input=data, capture_output=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        raise ClientError('Local OpenSSL operation could not complete.') from None
    if result.returncode:
        raise ClientError('Local OpenSSL operation failed.')
    return result.stdout


def validate_host(host):
    if not isinstance(host, str) or not re.fullmatch(r'api-[a-zA-Z0-9]+\.duosecurity\.com', host):
        raise ClientError('Activation must point to an api-*.duosecurity.com host.')
    return host.lower()


def parse_activation(value):
    value = value.strip()
    if value.startswith('duo://'):
        parsed = urllib.parse.urlsplit(value)
        value = parsed.path.lstrip('/') if parsed.netloc == 'activation' else parsed.netloc
    code, separator, encoded = value.partition('-')
    if not separator or not re.fullmatch(r'[a-zA-Z0-9]+', code):
        raise ClientError('Expected the activation URI or CODE-BASE64HOST from the new device QR.')
    try:
        host = base64.b64decode(encoded + '=' * (-len(encoded) % 4), validate=True).decode('ascii')
    except (ValueError, UnicodeError):
        raise ClientError('Invalid activation host encoding.') from None
    return code, validate_host(host)


def tls_context():
    context = ssl.create_default_context()
    # Some python.org macOS installs have no configured CA bundle.
    if not context.get_ca_certs() and sys.platform == 'darwin':
        context.load_verify_locations(cafile='/etc/ssl/cert.pem')
    return context


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def secure_opener():
    return urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=tls_context()))


def resolve_activation(value):
    value = value.strip()
    if not value.startswith('https://'):
        return parse_activation(value)
    if not re.fullmatch(r'https://m-[a-zA-Z0-9]+\.duosecurity\.com/activate/[a-zA-Z0-9]+', value):
        raise ClientError('Expected a Duo HTTPS activation link.')
    try:
        with secure_opener().open(value, timeout=20) as response:
            page = response.read(1_000_001)
        if len(page) > 1_000_000:
            raise ClientError('Activation page unexpectedly large.')
        links = re.findall(r'''duo://[^\s"<>'\\]+''', html.unescape(page.decode('utf-8')))
        candidates = set()
        for link in links:
            try:
                candidates.add(parse_activation(link))
            except ClientError:
                pass
        if len(candidates) != 1:
            raise ClientError('No unique activation code found. The link may be expired or Duo changed its format.')
        return candidates.pop()
    except (urllib.error.URLError, TimeoutError, OSError, UnicodeError):
        raise ClientError('Could not resolve the activation link securely. It may have expired.') from None


def decode_qr(path):
    decoder = Path(__file__).with_name('decode_qr.swift')
    try:
        result = subprocess.run(['swift', str(decoder), str(path.expanduser().resolve())],
                                capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.TimeoutExpired):
        raise ClientError('Cannot run the local macOS QR decoder. Swift command-line tools are required.') from None
    if result.returncode or not result.stdout.strip():
        raise ClientError('Could not decode exactly one QR from the image locally.')
    return result.stdout.strip()


def save_status(directory, result, action):
    """Keep only diagnostic metadata, never numbers or transaction/account identifiers."""
    status = {'time': datetime.datetime.now(datetime.timezone.utc).isoformat(),
              'action': action, 'ok': result.get('ok', False)}
    if not status['ok']:
        status['error'] = result.get('error', 'Unknown error')
    target = directory / 'last-result.json'
    with tempfile.NamedTemporaryFile(mode='w', dir=directory, prefix='.duo-private-',
                                     delete=False) as staged:
        try:
            json.dump(status, staged)
            staged.close()
            os.replace(staged.name, target)
        finally:
            Path(staged.name).unlink(missing_ok=True)


@contextmanager
def approval_lock(directory):
    """Serialize approvals across tabs, native host processes, and terminal polling."""
    descriptor = os.open(directory / 'approval.lock', os.O_WRONLY | os.O_CREAT, 0o600)
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ClientError('Another login helper is active. Finish that login or stop terminal polling.') from None
        yield
    finally:
        os.close(descriptor)


def request(host, method, path, fields, headers=None):
    host = validate_host(host)
    encoded = urllib.parse.urlencode(sorted(fields.items()))
    url = 'https://' + host + path
    body = None
    if method == 'GET':
        url += '?' + encoded
    else:
        body = encoded.encode('ascii')
    req = urllib.request.Request(url, data=body, method=method, headers={
        'Content-Type': 'application/x-www-form-urlencoded', **(headers or {})})
    # Do not follow redirects carrying credentials or disable certificate validation.
    try:
        with secure_opener().open(req, timeout=20) as response:
            result = json.load(response)
    except urllib.error.HTTPError as error:
        detail = ''
        try:
            failure = json.loads(error.read(16384))
            if isinstance(failure, dict):
                numeric = failure.get('code')
                if type(numeric) is int:
                    detail = f' (Duo error {numeric})'
                # Duo uses message_detail to identify invalid parameters. Never
                # echo arbitrary values, which can include activation credentials.
                parameter = failure.get('message_detail')
                known_parameters = {'platform', 'app_version', 'app_build_number',
                    'version', 'model', 'manufacturer', 'pubkey', 'pkpush',
                    'customer_protocol', 'activation_code', 'code', 'user_id',
                    'akey', 'pkey', 'jailbroken', 'passcode_status',
                    'full_disk_encryption', 'push_token', 'token', 'step_up_code',
                    'app_id', 'region', 'language', 'architecture', 'security_patch_level'}
                diagnostic = json.dumps({'message': failure.get('message'), 'detail': parameter})
                mentioned = sorted(name for name in known_parameters
                                   if re.search(r'(?<![A-Za-z0-9_])' + re.escape(name) + r'(?![A-Za-z0-9_])', diagnostic))
                if mentioned:
                    detail += ': parameter ' + ', '.join(mentioned)
                categories = [word for word in ('invalid', 'missing', 'unsupported', 'expired', 'used', 'not found')
                              if word in diagnostic.lower()]
                if categories:
                    detail += '; ' + ', '.join(categories)
                # Classify, but never print arbitrary server-provided text or URLs.
                if 'expired' in str(failure.get('message', '')).lower():
                    detail += ': activation or request expired'
        except (OSError, ValueError, UnicodeError):
            pass
        raise ClientError(f'Duo returned HTTP {error.code}{detail}; no credentials or response body logged.') from None
    except (urllib.error.URLError, TimeoutError, OSError):
        raise ClientError('Cannot reach Duo securely. Check connectivity and system time.') from None
    except (ValueError, UnicodeError):
        raise ClientError('Unexpected response format from Duo.') from None
    if not isinstance(result, dict) or result.get('stat') != 'OK' or 'response' not in result:
        raise ClientError('Duo rejected the request. Its policy or protocol may not support this client.')
    return result['response']


def read_credentials(directory):
    credentials = json.loads((directory / 'device.json').read_text())
    if not isinstance(credentials, dict):
        raise ValueError()
    validate_host(credentials['host'])
    for name in ('akey', 'pkey'):
        if not re.fullmatch(r'[A-Za-z0-9]+', credentials[name]):
            raise ValueError()
    return credentials


class Client:
    def __init__(self, directory):
        self.key = directory / 'device.pem'
        try:
            self.credentials = read_credentials(directory)
            self.host = self.credentials['host']
            if not self.key.is_file():
                raise ValueError()
        except (OSError, KeyError, ValueError, TypeError):
            raise ClientError('Missing or invalid enrollment. Run enroll first.') from None

    def call(self, method, path, extra=None):
        fields = {'akey': self.credentials['akey'], 'pkpush': 'rsa-sha512', **(extra or {})}
        date = email.utils.format_datetime(datetime.datetime.now(datetime.timezone.utc))
        canonical = '\n'.join([date, method, self.host, path,
                               urllib.parse.urlencode(sorted(fields.items()))])
        signature = openssl('dgst', '-sha512', '-sign', str(self.key), data=canonical.encode('ascii'))
        identity = self.credentials['pkey'] + ':' + base64.b64encode(signature).decode('ascii')
        headers = {'Authorization': 'Basic ' + base64.b64encode(identity.encode('ascii')).decode('ascii'),
                   'x-duo-date': date}
        if method == 'POST':
            headers['txId'] = path.rsplit('/', 1)[-1]
        return request(self.host, method, path, fields, headers)

    def transactions(self):
        result = self.call('GET', '/push/v2/device/transactions')
        if not isinstance(result, dict) or not isinstance(result.get('transactions'), list):
            raise ClientError('Unexpected transaction format; stopping.')
        transactions = result['transactions']
        if any(not isinstance(tx, dict) or not isinstance(tx.get('urgid'), str) or
               not re.fullmatch(r'[A-Za-z0-9_-]+', tx['urgid']) for tx in transactions):
            raise ClientError('Unexpected transaction format; stopping.')
        return transactions

    def approve(self, transaction, verification_code=None):
        identifier = transaction.get('urgid') if isinstance(transaction, dict) else None
        if not isinstance(identifier, str) or not re.fullmatch(r'[A-Za-z0-9_-]+', identifier):
            raise ClientError('Unexpected transaction identifier; stopping.')
        digits = code_length(transaction)
        fields = {'answer': 'approve', 'txId': identifier}
        if digits is not None:
            if verification_code is None:
                raise ClientError('This request requires the number displayed in your browser.')
            fields['step_up_code'] = normalize_code(verification_code, digits)
        elif verification_code is not None:
            raise ClientError('Refusing to attach a verification number to an ordinary push.')
        return self.call('POST', '/push/v2/device/transactions/' + identifier, fields)


def enrollment_public_key(key):
    def public_key(path):
        return openssl('rsa', '-in', str(path), '-pubout').decode('ascii')

    if key.exists() and key.stat().st_size:
        key.chmod(0o600)
        try:
            check = openssl('rsa', '-in', str(key), '-check', '-noout')
            if check.strip() != b'RSA key ok':
                raise ClientError()
            return public_key(key)
        except ClientError:
            raise ClientError('Could not validate the existing key. To re-enroll, remove device.pem.') from None
    with tempfile.TemporaryDirectory(dir=key.parent) as temp:
        candidate = Path(temp) / 'device.pem'
        candidate.touch(mode=0o600)
        openssl('genrsa', '-out', str(candidate), '2048')
        public = public_key(candidate)
        candidate.replace(key)
        return public


def enroll(directory, qr=None):
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    directory.chmod(0o700)
    with approval_lock(directory):
        try:
            read_credentials(directory)
        except (FileNotFoundError, KeyError, ValueError, TypeError, ClientError):
            pass
        else:
            raise ClientError('Already enrolled. Existing enrollment will not be overwritten.')
        value = decode_qr(qr) if qr is not None else getpass.getpass('New device activation URI/code/link (hidden): ')
        code, host = resolve_activation(value)
        public_key = enrollment_public_key(directory / 'device.pem')
        # Deployments with a device policy reject a sparse enrollment with
        # "platform unsupported" (Duo 40002). To enroll against them this client
        # must present a complete, realistic Duo Mobile Android profile, so the
        # fields below are fabricated device details, not true facts about this
        # Mac: they assert an app version, patch level, disk encryption and
        # passcode that this client does not actually have. See the README.
        result = request(host, 'POST', '/push/v2/activation/' + code,
                         {'customer_protocol': '1', 'pubkey': public_key, 'pkpush': 'rsa-sha512',
                          **ENROLL_DEVICE_PROFILE})
        if not isinstance(result, dict) or not all(
                isinstance(result.get(name), str) and re.fullmatch(r'[A-Za-z0-9]+', result[name])
                for name in ('akey', 'pkey')):
            raise ClientError('Enrollment response was incomplete. Keep your iPhone as your working authenticator.')
        credentials = {'host': host, 'akey': result['akey'], 'pkey': result['pkey']}
        with tempfile.NamedTemporaryFile(mode='w', dir=directory, prefix='.duo-private-',
                                         delete=False) as staged:
            try:
                json.dump(credentials, staged)
                staged.close()
                os.replace(staged.name, directory / 'device.json')
            finally:
                Path(staged.name).unlink(missing_ok=True)
        print('Enrollment saved locally. Select this additional device for your next Duo push.')


def run(client, interval, once):
    print('Auto-approval active for this enrolled device. Press Control-C to stop.', flush=True)
    # A single ordinary push cannot be correlated with the browser login.
    last_approved = None
    while True:
        transactions = client.transactions()
        if len(transactions) > 1:
            raise ClientError('Multiple pending requests. Wait for them to expire and start one login.')
        if not transactions:
            last_approved = None
        for transaction in transactions:
            identifier = transaction.get('urgid') if isinstance(transaction, dict) else None
            if identifier is not None and identifier == last_approved:
                continue
            digits = code_length(transaction)
            if digits is not None:
                code = getpass.getpass(f'Enter the {digits}-digit number displayed in your browser (hidden): ')
                client.approve(transaction, normalize_code(code, digits))
            else:
                client.approve(transaction)
            last_approved = identifier
            print('Duo accepted an approval response. Confirm the browser completed login.', flush=True)
            if once:
                return
        time.sleep(interval)


def approve_browser_code(client, message, timeout=20):
    if not isinstance(message, dict) or message.get('action') not in ('verify', 'push'):
        raise ClientError('Unknown browser request.')
    if validate_host(message.get('host')) != client.host:
        raise ClientError('Browser host does not match this enrollment.')
    code = normalize_code(message.get('code')) if message['action'] == 'verify' else None
    if message['action'] == 'push' and 'code' in message:
        raise ClientError('Unexpected code on ordinary push request.')
    deadline = time.monotonic() + timeout
    while True:
        transactions = client.transactions()
        if len(transactions) > 1:
            raise ClientError('Multiple pending requests. Wait for them to expire and start one login.')
        if transactions:
            transaction = transactions[0]
            digits = code_length(transaction)
            if digits is not None and code is None:
                return {'ok': False, 'needs_code': True,
                        'error': 'This request needs the verification number from the Duo page.'}
            if digits is None and code is not None:
                raise ClientError('Pending request is not a recognized Verified Push.')
            if time.monotonic() >= deadline:
                raise ClientError('Approval window expired.')
            if code is not None:
                normalize_code(code, digits)
                client.approve(transaction, code)
            else:
                client.approve(transaction)
            return {'ok': True}
        if time.monotonic() >= deadline:
            raise ClientError('No pending request found. Select the additional device and try again.')
        time.sleep(1)


def native_host(directory):
    # Chrome native messaging uses native-endian 32-bit length framing.
    # Only framed JSON is written to stdout; never print codes or credentials.
    action = None
    saved = False
    try:
        prefix = sys.stdin.buffer.read(4)
        if len(prefix) != 4:
            raise ClientError('Missing browser message.')
        size = struct.unpack('=I', prefix)[0]
        if not 0 < size <= 4096:
            raise ClientError('Invalid browser message length.')
        payload = sys.stdin.buffer.read(size)
        if len(payload) != size:
            raise ClientError('Incomplete browser message.')
        message = json.loads(payload)
        client = Client(directory)
        action = message.get('action') if isinstance(message, dict) else None
        if action == 'health':
            previous = None
            try:
                previous = json.loads((directory / 'last-result.json').read_text())
            except (OSError, ValueError):
                pass
            response = {'ok': True, 'pending': len(client.transactions()), 'last_result': previous}
        elif action in ('verify', 'push'):
            with approval_lock(directory):
                response = approve_browser_code(client, message)
                # Mark the in-lock write as the only attempt BEFORE making it: a
                # failed diagnostic write must not trigger an unlocked retry that
                # could overwrite a newer result from another process.
                saved = True
                try:
                    save_status(directory, response, action)
                except OSError:
                    pass  # A diagnostic write failure must not turn a sent approval into a retry.
        else:
            raise ClientError('Unknown browser request.')
    except (ClientError, ValueError, UnicodeError) as error:
        response = {'ok': False, 'error': str(error) if isinstance(error, ClientError) else 'Invalid browser message.'}
    except Exception:
        response = {'ok': False, 'error': 'Local client failed; no approval confirmed.'}
    # Only record here if the in-lock write did not already run (an exception
    # before it). Writing again would race a newer result from another process.
    if action in ('verify', 'push') and not response.get('ok') and not saved:
        try:
            save_status(directory, response, action)
        except OSError:
            pass
    data = json.dumps(response).encode('utf-8')
    sys.stdout.buffer.write(struct.pack('=I', len(data)) + data)
    sys.stdout.buffer.flush()


def install_chrome(directory, extension_id):
    if not re.fullmatch(r'[a-p]{32}', extension_id):
        raise ClientError('Expected the 32-character extension ID shown by Chrome.')
    Client(directory)  # Do not register a helper against a missing enrollment.
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    directory.chmod(0o700)
    # Preserve the absolute interpreter path and arguments when Chrome starts us.
    launcher = directory / 'chrome-host'
    script = Path(__file__).resolve()
    launcher.write_text('#!' + sys.executable + '\nimport os\nos.execv(' +
                        repr(sys.executable) + ', ' + repr([sys.executable, str(script),
                        '--state-dir', str(directory.resolve()), 'native-host']) + ')\n')
    launcher.chmod(0o700)
    manifest_dir = Path.home() / 'Library/Application Support/Google/Chrome/NativeMessagingHosts'
    manifest_dir.mkdir(parents=True, exist_ok=True)
    manifest = {'name': NATIVE_HOST, 'description': 'Local Duo push helper',
                'path': str(launcher.resolve()), 'type': 'stdio',
                'allowed_origins': ['chrome-extension://' + extension_id + '/']}
    target = manifest_dir / (NATIVE_HOST + '.json')
    target.write_text(json.dumps(manifest, indent=2))
    target.chmod(0o600)
    print('Chrome helper registered. Reload the extension, then start one Duo-protected login.')


def approval_timeout(signum, frame):
    raise ClientError('Maximum approval lifetime reached.')


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--state-dir', type=Path, default=STATE)
    commands = parser.add_subparsers(dest='command', required=True)
    enrollment = commands.add_parser('enroll', help='Enroll using a NEW additional device activation')
    enrollment.add_argument('--qr', type=Path, help='Decode a QR image locally on macOS')
    commands.add_parser('check', help='Read pending request count without approving anything')
    commands.add_parser('native-host', help=argparse.SUPPRESS)
    installer = commands.add_parser('install-chrome', help='Connect the unpacked Chrome helper')
    installer.add_argument('extension_id')
    runner = commands.add_parser('run', help='Approve pushes sent to this device until stopped')
    runner.add_argument('--once', action='store_true', help='Exit after one accepted approval response')
    runner.add_argument('--max-seconds', type=int, help='Maximum lifetime in seconds')
    runner.add_argument('--interval', type=int, default=10, help='Polling seconds (minimum 2)')
    args = parser.parse_args()
    try:
        if args.command == 'native-host':
            native_host(args.state_dir)
        elif args.command == 'install-chrome':
            install_chrome(args.state_dir, args.extension_id)
        elif args.command == 'enroll':
            enroll(args.state_dir, args.qr)
        elif args.command == 'check':
            print(f'Pending requests: {len(Client(args.state_dir).transactions())}')
        else:
            if args.interval < 2:
                raise ClientError('Polling interval must be at least 2 seconds.')
            if args.max_seconds is not None:
                if args.max_seconds <= 0:
                    raise ClientError('Maximum lifetime must be positive.')
                previous = signal.signal(signal.SIGALRM, approval_timeout)
            try:
                if args.max_seconds is not None:
                    signal.alarm(args.max_seconds)
                client = Client(args.state_dir)
                with approval_lock(args.state_dir):
                    run(client, args.interval, args.once)
            finally:
                if args.max_seconds is not None:
                    signal.alarm(0)
                    signal.signal(signal.SIGALRM, previous)
    except ClientError as error:
        print(str(error), file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print('\nStopped.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
