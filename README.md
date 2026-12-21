<div align="center">

<img src="./secureshield-banner.png" alt="SecureShield — cryptographic security research, private messaging, encrypted files, MFA and device verification" width="100%">

# SecureShield-ChaCha20-E2EE

**A cryptographic research prototype for end-to-end encrypted messaging, file exchange and device identity verification.**

`Python` · `JavaScript / WebCrypto` · `SQLite` · `IndexedDB` · `Argon2id` · `TOTP MFA`

[Architecture](#system-architecture) · [Animated workflow](#animated-workflow) · [Use case](#real-world-use-case) · [Run locally](#run-locally) · [Testing](#testing-and-validation)

</div>

> **Research status:** Working educational prototype — not independently audited, production-ready, or a replacement for a reviewed secure messaging protocol.

## Project overview

SecureShield explores a practical cybersecurity question: **how can a messaging application route messages and files without receiving their readable content?**

The project began with **ChaCha20-Poly1305 authenticated encryption on the server**. It evolved into browser-based end-to-end encryption (E2EE) using **X25519, HKDF-SHA256, AES-256-GCM and Ed25519**, supported by strong password hashing, authenticator-app MFA, device verification and session management.

In the upgraded workflow, the sender encrypts content before upload, the server verifies and routes signed ciphertext envelopes, and the recipient verifies and decrypts the payload locally. The server still manages accounts, public keys and routing metadata.

| Problem | SecureShield's approach |
|:--|:--|
| Server-side encryption may expose readable content to the service | Move new payload encryption and decryption to the browser |
| Password-only access is insufficient | Argon2id password hashing, TOTP MFA and login throttling |
| Public-key substitution can undermine secure messaging | Out-of-band device fingerprint comparison and signed key bundles |
| Multiple devices need separate encrypted deliveries | Generate one signed encrypted envelope per active recipient device |
| Lost or unwanted devices can retain access | Device and session revocation for future access |

## Animated workflow

<div align="center">
<img src="./e2ee-workflow.gif" alt="Animated six-step workflow showing authentication, fingerprint verification, browser encryption, ciphertext storage, recipient decryption and device revocation" width="100%">
</div>

*Conceptual animation of the implemented architecture; not a live recording or proof of production security. [View a static frame](./e2ee-workflow-preview.png).*

### What happens to a message?

1. **Authenticate** — Sign in, enroll TOTP MFA if necessary, and register the browser's public device keys.
2. **Verify identity** — Obtain the recipient's signed device bundle and compare the signing-key fingerprint through a separate trusted channel.
3. **Encrypt and sign** — Use ephemeral X25519 key agreement, HKDF-SHA256 and AES-256-GCM; sign the resulting envelope with Ed25519.
4. **Route and store** — Send the signed ciphertext, nonce, public key and routing metadata to the API. The server verifies and stores the envelope.
5. **Verify and recover** — The recipient checks the sender's key and signature, derives the corresponding AES key, authenticates the ciphertext and decrypts locally.
6. **Manage devices** — List devices and sessions, revoke unwanted sessions and exclude revoked devices from future delivery.

## System architecture

```mermaid
flowchart LR
    subgraph SB["Sender browser - trusted endpoint"]
        S["Message or file"]
        K1["WebCrypto<br/>X25519 + HKDF"]
        ENC["AES-256-GCM<br/>Ed25519 signature"]
        I1[("IndexedDB<br/>private device keys")]
        S --> K1 --> ENC
        I1 --> ENC
    end

    subgraph SERVER["Python WSGI server"]
        AUTH["Account / MFA / session controls"]
        API["E2EE API<br/>Signature and routing validation"]
        STORE[("SQLite<br/>Signed ciphertext + metadata")]
        AUTH --> API
        API --> STORE
    end

    subgraph RB["Recipient browser - trusted endpoint"]
        VERIFY["Verify sender fingerprint<br/>and Ed25519 signature"]
        DEC["X25519 + HKDF<br/>AES-GCM tag verification and decryption"]
        I2[("IndexedDB<br/>private device keys")]
        RESULT["Recovered message or file"]
        VERIFY --> DEC --> RESULT
        I2 --> DEC
    end

    ENC -->|"Signed ciphertext only"| API
    STORE -->|"Recipient-specific envelope"| VERIFY
```

**Trust boundary:** Message and file plaintext, and E2EE private keys, are not submitted through the normal E2EE routes. The service sees routing metadata and distributes client JavaScript and public keys; an actively malicious server or compromised browser is outside the demonstrated protection model.

## Real-world use case

### Confidential document exchange

Imagine a security analyst, **Alice**, wants to share a sample incident report with a colleague, **Bob**. Both open SecureShield, use MFA and register their devices. Alice independently verifies Bob's device fingerprint, selects the file and encrypts it locally. The application server receives a signed ciphertext envelope rather than readable report contents. Bob retrieves his device-specific envelope and decrypts it in his browser after signature and authentication checks.

```mermaid
sequenceDiagram
    autonumber
    participant A as Alice browser
    participant S as SecureShield API
    participant D as SQLite
    participant B as Bob browser
    A->>S: Request Bob's active public device bundles
    S-->>A: Signed bundles
    Note over A,B: Compare signing-key fingerprint through a trusted channel
    Note over A: Derive key, encrypt report, sign envelope
    A->>S: POST signed ciphertext envelope
    S->>S: Validate session, MFA status, devices and signature
    S->>D: Insert recipient-device envelope
    S-->>A: Delivery accepted
    B->>S: Fetch own device inbox
    S->>D: Query Bob's device envelopes
    D-->>S: Stored encrypted records
    S-->>B: Signed ciphertext and sender public key
    Note over B: Verify sender, authenticate and decrypt locally
```

**Expected outcome:** Alice and Bob can exchange a demonstration file while the honest server stores opaque encrypted contents. File names, sizes, identities and timestamps remain visible. This is an illustrative use case, not an endorsement for handling real incident reports with an unaudited prototype.

## Key capabilities

| Domain | Implemented capability |
|:--|:--|
| **Encryption** | Browser-side authenticated encryption for new messages and files |
| **Key agreement** | Ephemeral X25519 with the recipient device's long-term agreement key |
| **Key derivation** | HKDF-SHA256 with fresh salt and protocol-specific context |
| **Integrity & origin** | AES-GCM authentication tag and Ed25519 signatures on device bundles and ciphertext envelopes |
| **Account security** | Argon2id password hashing; legacy PBKDF2 hash migration; required composition policy for new passwords |
| **MFA** | QR-based authenticator enrollment and six-digit TOTP verification; configured 120-second period |
| **Device security** | Non-extractable WebCrypto private keys, fingerprint comparison, device-specific inboxes and revocation |
| **Session security** | Hashed bearer-session tokens, 12-hour expiration, session listing, revocation and username/IP login throttling |
| **Data management** | SQLite persistence, signed ciphertext-envelope validation, duplicate-ID rejection and selected audit events |

### Why ChaCha20 is in the project name

| | Original implementation | Upgraded E2EE implementation |
|:--|:--|:--|
| **Encryption location** | Python server | Sender and recipient browsers |
| **Authenticated cipher** | ChaCha20-Poly1305 | AES-256-GCM |
| **Key ownership** | Server-derived master key | Recipient device's private key and ephemeral agreement |
| **Server access** | Can decrypt legacy records | Normal E2EE routes do not receive content plaintext |
| **Default availability** | Disabled; authenticated legacy requests return HTTP 410 | Enabled for MFA-enrolled accounts |

ChaCha20-Poly1305 is not inherently unsuitable for E2EE. The security improvement illustrated here is the **change in key ownership and plaintext boundary**, not a claim that AES-GCM is universally better.

## Built with

| Layer | Technologies |
|:--|:--|
| Frontend | HTML, CSS, JavaScript, browser WebCrypto API |
| Backend | Python WSGI, standard-library request routing |
| Cryptography | `cryptography`, ChaCha20-Poly1305, X25519, HKDF-SHA256, AES-256-GCM, Ed25519 |
| Authentication | `argon2-cffi`, TOTP, `qrcode` |
| Storage | SQLite (server), IndexedDB (private device keys), localStorage (public device information and accepted sender keys) |
| Validation | pytest and Node.js WebCrypto tests |

## Run locally

### Prerequisites

- Python 3.10+ recommended.
- Current Chromium-based browser with WebCrypto support for X25519 and Ed25519.
- Authenticator application that respects a **120-second TOTP period**.
- Node.js with X25519/Ed25519 WebCrypto support (for the JavaScript test).

Download or clone the repository using GitHub's **Code** menu. Open the extracted folder containing `run.py` and `requirements.txt` in VS Code.

### Windows (PowerShell)

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python run.py
```

### Linux / macOS

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python run.py
```

Open **[http://127.0.0.1:8000](http://127.0.0.1:8000)**. The development server initializes SQLite automatically and binds to the loopback interface.

<details>
<summary><b>Two-user demonstration (recommended for interviews)</b></summary>

1. Open the application in two separate browser profiles, or on separate supported browser environments. Create a demo account in each profile with a unique strong password.
2. Sign in, select **Set up MFA**, scan the enrollment QR with your authenticator and confirm its current six-digit code. Do this for both accounts.
3. Sign in again using the password and authenticator code. Each browser registers its public keys.
4. Compare the recipient's device signing-key fingerprint with the fingerprint displayed by the other browser through an independent trusted channel.
5. Send a non-sensitive demo message. Refresh the recipient's inbox and independently compare the new sender fingerprint when prompted.
6. Send a small non-sensitive test file and decrypt/download it from the receiving profile.
7. Explore session and device controls. Revoking a device prevents future server delivery, not access to content it has previously acquired.

**Never publish the provisioning QR code, MFA seed, OTPs, bearer tokens or private keys.** Clearing site data can make older content unrecoverable; the prototype has no secure key backup.

</details>

## Testing and validation

From the project root, with dependencies installed:

```bash
python -m pytest -q
node tests/webcrypto_e2ee_test.mjs
```

| Test area | Coverage in supplied tests |
|:--|:--|
| Legacy cryptography | AEAD round-trip, fresh nonce, tampering, wrong associated data and HMAC |
| Account / API | Registration, authentication, password policy, MFA, QR period, session revocation and throttling |
| E2EE API | Signed device bundles, device-specific delivery, ciphertext storage, duplicate IDs and revoked devices |
| WebCrypto | Text and binary round-trip, invalid ciphertext rejection |

**Evidence status:** The source includes **15 Python tests**. The accompanying project presentation reports all 15 passed; they were not rerun in the README-preparation environment because Python dependencies were unavailable. The Node.js WebCrypto test was independently rerun and passed. API tests use synthetic envelopes, while the Node test exercises the cryptographic primitives; neither is an independent security audit.

<details>
<summary><b>What the microbenchmark measured</b></summary>

The accompanying research report recorded a local Node.js v24.24.0 microbenchmark of the code's envelope functions. For one recipient device, 30 retained runs per payload, after five warm-up runs:

| Payload | Median create | Median open | Serialized envelope |
|--:|--:|--:|--:|
| 1 KiB | 0.773 ms | 0.688 ms | 1,752 bytes |
| 8 KiB | 0.673 ms | 0.591 ms | 11,309 bytes |
| 64 KiB | 1.345 ms | 1.137 ms | 87,768 bytes |

These are illustrative local observations, not network or application throughput measurements. They exclude HTTP, SQLite, authentication and UI costs; the benchmark used synthetic IDs. Results vary by runtime, environment and payload.

</details>

## Project structure

Expected repository layout after uploading the application source and the three README visual files:

```text
SecureShield-ChaCha20-E2EE/
├── run.py                         # Local WSGI entry point
├── requirements.txt               # Python dependencies
├── secureshield/
│   ├── app.py                     # API, MFA, sessions, signed envelopes
│   ├── crypto.py                  # Legacy ChaCha20-Poly1305 and HMAC
│   └── db.py                      # SQLite schema and migrations
├── templates/
│   └── index.html                 # Browser workspace
├── static/
│   ├── app.js                     # WebCrypto, device management and UI
│   └── style.css
├── tests/
│   ├── test_crypto.py
│   ├── test_api.py
│   ├── test_e2ee.py
│   └── webcrypto_e2ee_test.mjs
├── secureshield-banner.png        # README banner
├── e2ee-workflow.gif              # Animated encryption workflow
├── e2ee-workflow-preview.png      # Static workflow preview
├── .env.example
├── .gitignore
├── SECURITY.md
└── README.md
```

<details>
<summary><b>Key API endpoints</b></summary>

All protected routes require an authenticated bearer session; E2EE message and file routes also require account MFA to be enabled.

| Method | Endpoint | Purpose |
|:--|:--|:--|
| POST | `/api/register` | Create account |
| POST | `/api/login` | Authenticate and obtain a session |
| POST | `/api/mfa/setup` | Start authenticator enrollment |
| POST | `/api/mfa/enable` | Verify setup code and enable MFA |
| GET | `/api/sessions` | List session records |
| POST | `/api/sessions/revoke-others` | Revoke other sessions |
| POST | `/api/e2ee/devices/register` | Register signed public device bundle |
| GET | `/api/e2ee/devices` | Retrieve active public device bundles |
| POST | `/api/e2ee/devices/{id}/revoke` | Revoke an owned device |
| POST / GET | `/api/e2ee/messages` | Submit / retrieve signed message envelopes |
| POST / GET | `/api/e2ee/files` | Submit / retrieve signed file envelopes |

</details>

## Security boundaries and future scope

SecureShield is intended for controlled research and learning. I explicitly acknowledge these limitations because evaluating risk and defining a threat model are integral to cybersecurity engineering.

| Current limitation | Future research direction |
|:--|:--|
| Manual device fingerprint verification | Authenticated key directory or key transparency |
| No ratcheting or forward secrecy for historical messages | A reviewed ratchet-based messaging protocol |
| No secure key or MFA recovery | Secure key backup, recovery codes and key lifecycle policies |
| Service can alter delivered JavaScript; compromised endpoints expose content | Verifiable client distribution and stronger endpoint trust |
| Filenames, sizes and communication metadata remain visible | Metadata minimization and privacy-preserving routing |
| Prototype session, MFA and envelope checks have remaining hardening needs | Per-session MFA assurance, replay prevention and atomic validation |
| No independent security audit or production assessment | Review, penetration testing, deployment hardening and expanded test coverage |

See the project source's `SECURITY.md` for the supplied security status. Keep legacy server-decrypted routes disabled. Do not expose the loopback development server to the public internet. Before committing, exclude `.env`, `instance/` data, master keys, SQLite databases, logs, MFA secrets and other credentials. Do not commit screenshots containing provisioning QR codes.

## Skills demonstrated

This project demonstrates practical work across the security engineering lifecycle:

- **Cryptographic design:** authenticated encryption, key agreement, key derivation, digital signatures and trust boundaries.
- **Application security:** password hashing, MFA, access control, session management, device verification and secure data handling.
- **Full-stack implementation:** Python WSGI API, JavaScript WebCrypto, SQLite persistence and IndexedDB client storage.
- **Security validation:** tests for tampered data, invalid signatures, replayed message IDs, device revocation and ciphertext storage.
- **Research communication:** architecture design, protocol documentation, evidence interpretation and explicit discussion of limitations.

## Author

**Chinnamgari Vasanthkumar**  
B.Tech — Cyber Security  
Independent cybersecurity and cryptographic research project

> **Research objective:** Learn how cryptographic primitives, account security, device trust and application architecture work together to limit plaintext exposure in a messaging system.

### Standards and references

- [RFC 8439 — ChaCha20 and Poly1305](https://www.rfc-editor.org/rfc/rfc8439)
- [RFC 7748 — X25519](https://www.rfc-editor.org/rfc/rfc7748)
- [RFC 5869 — HKDF](https://www.rfc-editor.org/rfc/rfc5869)
- [RFC 8032 — Ed25519](https://www.rfc-editor.org/rfc/rfc8032)
- [NIST SP 800-38D — GCM](https://csrc.nist.gov/pubs/sp/800/38/d/final)
- [RFC 9106 — Argon2](https://www.rfc-editor.org/rfc/rfc9106)
- [RFC 6238 — TOTP](https://www.rfc-editor.org/rfc/rfc6238)
