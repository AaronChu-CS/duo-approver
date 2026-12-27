# Headless Duo approver

An experimental, self-hosted client for **ordinary Duo pushes** and **Verified Push
number matching** on macOS, plus an optional Chrome helper that approves them
automatically while you log in. You enroll it as a *separate* Duo Mobile device
and it approves pushes sent to that device from your own computer, so you do not
have to reach for your phone.

It speaks an **undocumented Duo device protocol** (the one Duo Mobile itself uses),
not Duo's public, administrator-configured Auth API. It is a personal convenience
tool for accounts **you own**, and comes with no guarantees.

> ⚠️ **Read before using**
> - Use this only on your own account, where you are permitted to add your own
>   devices. Automating approvals can defeat the point of two-factor auth, so it
>   can also violate an organization's security policy. That is your call to make.
> - Enrollment sends a **fabricated** Duo Mobile Android device profile (see
>   [Enrollment](#enrollment)). These are supplied values, not true facts about
>   your Mac. Only enroll if you accept sending those claims.
> - It **approves ordinary pushes sent to the enrolled device whether or not you
>   started them** — it cannot tell a real login from someone using your stolen
>   password. Keep your phone enrolled as the real second factor and treat this as
>   an extra, best-effort convenience device.
> - The protocol, device policy, or Duo itself may change and stop it working at
>   any time. A successful enrollment or API response does **not** prove a full
>   browser login will complete.

## Requirements

- macOS (the QR decoder and the Chrome native-messaging paths are macOS-specific).
- Python 3.8+ (standard library only — no pip packages).
- The `openssl` command-line tool.
- Optional: Swift command-line tools, to decode an enrollment QR from a screenshot.
- Optional: Google Chrome, for the automatic in-browser helper.

## Enrollment

Pick **one state directory per enrollment**. The commands below default to
`~/Library/Application Support/duo-local`; pass `--state-dir /path/to/dir` before
the subcommand (for `enroll`, `check`, `run` and `install-chrome`) to use another.
The Chrome launcher records the directory chosen at installation.

**Keep your existing phone enrolled.** In your Duo device management, use
**Add another device → Duo Mobile → I have a tablet** (or the equivalent
number-free path) to create a *separate* entry. Do **not** enter your existing
phone number, "Replace phone", or "Reactivate Duo Mobile" — those can invalidate
the phone's working activation. The QR alone does not tell this client whether it
belongs to a new device or your phone, so confirm the path in the portal first.

The enrollment QR contains either a `duo://` URI or a Duo HTTPS activation link.
Get its text **locally** — do not upload the QR to an online decoder or paste it
into a chat. The client accepts Duo URIs, `CODE-BASE64HOST` payloads, and
`https://m-….duosecurity.com/activate/…` links (resolved directly with Duo using
certificate validation; arbitrary web links are rejected).

On macOS you can hand it a screenshot directly:

```sh
python3 duo_local.py enroll --qr ~/Downloads/duocode.png
```

This uses Apple's Vision framework locally (Swift tools required); the image stays
on your machine and its decoded secret is never printed. Or paste the activation
text at the hidden prompt:

```sh
python3 duo_local.py enroll
```

The client submits its public key with a **fabricated Duo Mobile Android profile**
(`ENROLL_DEVICE_PROFILE` in `duo_local.py`: platform, manufacturer, model, OS and
app versions, patch level, encryption and passcode flags). A sparse profile is
rejected by deployments with a device policy ("platform unsupported", Duo error
40002), which is why the full set is sent. These values do not describe or verify
your Mac.

After enrolling, confirm in the portal that **both your phone and the new device**
appear and that the phone still works. HTTP success alone does not prove the two
entries are separate. Completed local credentials are never overwritten by a later
`enroll`; use a fresh `--state-dir` for a new enrollment.

## First test

Start a login on your Duo-protected account and select the newly enrolled device
for the push, then:

```sh
python3 duo_local.py check
python3 duo_local.py run --once
```

`check` reports how many requests are pending and approves nothing. `run --once`
waits for one request, approves it, then exits. For Verified Push, `run` asks at a hidden prompt for the number shown in your
browser (leading zeroes preserved, spaces removed); the number is included in the
signed approval. Confirm the browser actually finishes logging in — an API
response alone is not proof.

## Automatic pushes in Chrome (optional)

The included extension approves pushes for you while you log in, with no terminal
running:

1. Open `chrome://extensions` and enable **Developer mode**.
2. **Load unpacked** → select this repository's `chrome` folder.
3. Copy the extension's 32-character ID from its card.
4. From the repository directory, run `python3 duo_local.py install-chrome YOUR_EXTENSION_ID`.
5. Reload the extension, then start a fresh login and select the enrolled device.

Chrome launches the local Python client when it sees a visible verification number
or a recognized ordinary-push waiting screen (e.g. **Open Duo Mobile**) on a Duo
`https://api-*.duosecurity.com/frame/` page (the extension is registered for
`*.duosecurity.com/frame/` but only acts on Duo's `api-*` API hosts). Do **not** run `run` at the same time as
the helper — a local file lock prevents two approvers sharing a state directory.

The helper passes messages through Chrome native messaging to the local client. The
extension does not save numbers, send them to any other service, or read passwords —
the displayed number is handed to the local client, which includes it in the signed
approval sent to Duo (and nowhere else). Your enrollment key stays outside Chrome, and
outside this repository when you use the default state directory. It checks the browser host against the
enrolled Duo host, proceeds only when exactly one request is pending, validates
number length, and never approves a numbered request without a number. It does not
independently correlate the browser session to a transaction ID, so an ordinary
push can still approve an unrelated request if it is the only one pending; multiple
pending requests stop approval. No biometric or Bluetooth proximity checks are
performed.

Pin the extension to see status: `…` processing, `OK` Duo accepted, `#` needs a
number, `!` setup or approval failed (hover for the error). Clicking it does a
**read-only** connection check and shows the pending count and the last attempt's
time and result — useful to tell a helper approval from a browser that merely
remembered a prior login.

## Ongoing use

```sh
python3 duo_local.py run
```

Polls every 10 seconds (configurable with `--interval`, minimum 2) and approves
ordinary requests sent to this device, **including ones you did not initiate** — it
cannot distinguish a legitimate login from a stolen password. Verified Push
requests need a number typed at the prompt; use the Chrome helper for automatic
number entry. It stops on network/API errors or when multiple requests are pending.
`--max-seconds N` caps its lifetime; `--once` exits after one approval. Control-C
stops it.

To revoke access, remove the device in your Duo device portal; your phone stays
separately enrolled. To stop the Chrome mode, disable or remove the extension (its
native-host registration lives at
`~/Library/Application Support/Google/Chrome/NativeMessagingHosts/local.duo.number_verification.json`).
Moving the repository or changing Python installations means rerunning
`install-chrome`.

The private key and enrollment identifiers live in the chosen state directory
(directory mode 700, files 600). Other processes running as your user can still
read them. TLS certificate validation stays on; the client does not log credentials
or responses. `last-result.json` stores only the attempt time, action type, success
flag, and a sanitized error. If Python has no CA bundle configured on macOS, the
client falls back to `/etc/ssl/cert.pem`.

## Development checks

```sh
python3 -m pytest                                   # unit tests for the client
node --test test_chrome.cjs tests/integration.cjs   # Chrome helper + end-to-end
```

Run from the repository root with pytest, Node.js and OpenSSL installed. Unit tests
cover number validation, leading zeroes, host checks, malformed/ambiguous requests,
private permissions, concurrent-process locking, native-message framing, the
generated launcher, and browser extraction/routing. The integration suite runs the
real `content.js`/`worker.js` with a simulated DOM and Chrome messaging API,
launches the real Python native handler in a subprocess, enrolls disposable
credentials, and sends signed requests through real TLS to a temporary localhost
Duo fixture (this needs permission to bind a localhost port). The production client
has no test-server override.

All tests run offline. They use no live Duo service, real Chrome profile, Keychain,
or saved account state, and they do not establish live login compatibility.

## Protocol references

This builds on prior reverse-engineering of the Duo device protocol. TLS
verification stays enabled and the fabricated Android posture claims are sent as
documented above.

- synackDUO — https://github.com/dinosn/synackDUO/blob/main/main.py
- ruo — https://github.com/falsidge/ruo
- duo-hotp (the unsupported-platform / 40002 enrollment fix) — https://github.com/WillForan/duo-hotp
- Auto-2FA (Verified Push fields and browser selector) — https://github.com/FreshSupaSulley/Auto-2FA
- Chrome native messaging — https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging

Duo's public Auth API is a different, administrator-configured integration:
https://duo.com/docs/authapi

## License

MIT — see [LICENSE](LICENSE). Provided as-is, with no warranty. Not affiliated with
or endorsed by Cisco/Duo Security.
