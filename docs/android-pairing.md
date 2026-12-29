# Android wireless pairing

The local owner can pair an Android 11+ device in **Add device → Android → ADB TLS**. Only pair equipment you administer. Android grants the paired key ADB access, which is broader than HomeTower’s fixed checks. Agent permissions remain a separate decision.

## Pair and verify

1. On a trusted local network, open **Developer options → Wireless debugging** on Android. Register the numeric IP and **debugging port** from the main screen. HomeTower accepts private or link-local addresses for pairing and supports loopback for isolated tests. Check the address and port even for discovered devices.
2. Choose **Probe host key**. Compare the address and TLS fingerprint through an independent trusted channel before confirming. Android settings may show only the address and port. If you cannot establish trust in the fingerprint, stop. Confirmation creates an isolated key in the controller’s OS keyring.
3. On the phone, choose **Pair device with pairing code**. Check the IP matches the registration. In the local wizard, enter the dialog’s **temporary pairing port** and six-digit code, including any leading zero. Keep the dialog open and choose **Pair this key**. If [additional owner verification](owner-check.md) is enabled, supply a separate owner code when prompted. Never send either code to an Agent.
4. Check **Paired devices** for the HomeTower key identified in the wizard. Choose **Verify** to test the original debugging port with the confirmed TLS pin and that key. Only a successful read-only Android probe makes the device managed. For an already paired key, go straight to verification.

## Recovery and revocation

- A wrong or expired code can close the dialog. Check the paired list first. If the key is present, try verification. Otherwise reopen the dialog for a new port and code. A timeout, canceled request or emergency stop can leave the phone paired even when the console received no confirmation.
- If the debugging address or port changes, edit the registration, probe and confirm again. If the public key changes, investigate before trusting the replacement. Restarting the Android debugging daemon can rotate its key. HomeTower never switches to plaintext automatically.
- Pausing, stopping or revoking cancels an in-flight pairing attempt. To remove access, revoke the device in HomeTower, forget this host under **Wireless debugging → Paired devices** on Android, then confirm cleanup in the console. Local key deletion alone cannot remove the trusted host entry from Android.

## Implementation and evidence

The local-only POST endpoint uses the normal console CSRF and optional owner-code checks. It accepts one confirmed request per attempt for a bound, pairable Android TLS device. The target address comes from the registration. The debugger and pairing service use separate ports. The controller rechecks the debugging pin before the code exchange. The pairing service authenticates via the temporary code and has a separate certificate. Pairing alone does not authenticate the debugging endpoint.

HomeTower uses the [Go ADB pairing protocol library](https://pkg.go.dev/github.com/pgaskin/go-adb/adb/adbproto/pairconn) with the same per-device certificate and ADB public key line as the subsequent TLS client. No system ADB daemon, user ADB key, subprocess, temporary key file or additional listener is involved. The UI masks the code and clears its input at submission. The controller discards the returned Android GUID and raw pairing errors. Audit events record the operation and outcome without the code. The browser and Go runtime may retain transient copies in memory.

New confirmations use SHA-256 of the TLS certificate’s SubjectPublicKeyInfo, labeled `x509-spki-sha256`. [Android’s transport](https://android.googlesource.com/platform/packages/modules/adb/+/refs/heads/android14-release/transport.cpp) can issue a new leaf for each handshake with the [daemon key](https://android.googlesource.com/platform/packages/modules/adb/+/refs/heads/main/daemon/auth.cpp). Existing `x509-sha256` bindings continue to require the exact certificate. If a legacy binding cannot be reused, revoke it, remove the old host on Android and start a fresh registration.

Loopback tests use an isolated pairing server and a separate TLS debugger. They cover incorrect codes, changed pins, renewed certificates, client-key reuse, cancellation, verification, reconnection and revocation. These tests do not establish compatibility with a physical phone or specific Android build.
