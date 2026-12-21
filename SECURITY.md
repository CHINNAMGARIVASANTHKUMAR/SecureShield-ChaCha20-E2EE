# SecureShield Advanced E2EE Security Status

## Implemented in this build
- Client-side browser encryption for the new `/api/e2ee/*` routes. Message and file plaintext is encrypted before the request is sent.
- Per-browser device identity using non-extractable WebCrypto Ed25519 signing and X25519 key-agreement private keys. Private CryptoKey objects are stored in IndexedDB; public keys are registered with the server.
- X25519 ephemeral-static shared-secret derivation, HKDF-SHA256 key derivation and AES-256-GCM authenticated encryption for each recipient device envelope.
- Ed25519 signatures on ciphertext envelopes; the API verifies sender-device signatures and the receiving browser verifies them again.
- Multi-device delivery: one independently encrypted envelope is created for each active recipient device.
- Device listing and owner-initiated device revocation. Revoked devices are excluded from new deliveries and their sessions are deleted.
- Legacy server-decrypted `/api/messages` and `/api/files` endpoints return HTTP 410 by default.
- Argon2id password hashing, PBKDF2 legacy hash migration, TOTP MFA, login throttling, session management and production master-key configuration checks.

## What the server can and cannot see
For records created through `/api/e2ee/messages` and `/api/e2ee/files`, the server stores ciphertext envelopes and public keys. It does not receive the message/file plaintext or the device private keys, so it cannot decrypt those E2EE payloads using the server master key. Metadata such as usernames, device names, sender/recipient IDs, timestamps and filenames is visible to the server.

Existing records created by the previous server-mediated version are **not** E2EE. They remain protected by the old server master key and can be decrypted by a server that has that key. They must not be described as E2EE. Legacy APIs are disabled by default; do not set `SECURESHIELD_ENABLE_LEGACY_SERVER_ENCRYPTION=1` for confidential use.

## Important limitations — not production-ready
- This is a learning/prototype E2EE design, not a reviewed Signal Protocol implementation. It does not provide a Double Ratchet, forward secrecy for stored historical messages, post-compromise security, asynchronous prekey management, or automatic key rotation.
- The first device-key trust decision depends on comparing fingerprints with the contact through a separate trusted channel. The server is not a key-transparency service; without out-of-band fingerprint verification, a malicious server could substitute public keys.
- Device revocation prevents future deliveries but cannot erase ciphertext already downloaded by a revoked device. Previously sent ciphertext may remain decryptable by that device.
- Private keys are non-extractable WebCrypto CryptoKeys in browser IndexedDB, but browser-profile compromise, malicious extensions, endpoint malware, or an unlocked compromised device can expose plaintext while in use. Because this demo serves JavaScript from the same server, an actively malicious server able to replace the frontend code could capture plaintext or key operations; protect the client distribution with signed/reproducible releases before claiming protection from an actively hostile server.
- Losing browser storage means losing access to that device's keys and historical messages/files. There is no secure cross-device backup or recovery flow.
- Browser support requires WebCrypto X25519 and Ed25519. Use a current Chromium-based browser on `localhost` or HTTPS. The UI fails closed if those algorithms are unavailable.
- File names, file sizes, sender/recipient identities and timing metadata are not encrypted.
- No independent cryptographic audit or production penetration test has been performed. Do not market this prototype as audited or production-ready.

## Operational requirements
- Deploy only behind HTTPS. Keep bearer tokens private.
- Use a hardened production session design, secure secret storage, database backups, shared rate limiting, CSRF protections where applicable, dependency scanning and independent security review before real user data.
- Run `python -m pytest -q` and `node tests/webcrypto_e2ee_test.mjs` before each release.
