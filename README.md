# Secure Communication & Cryptographic Security Lab

An educational, TLS-inspired client–server protocol implemented in Python to investigate authenticated key exchange, encrypted network communication, and security event detection.

The project combines established cryptographic primitives with a custom protocol and a controlled localhost investigation environment. It is **not a production TLS implementation** and must not be used to protect real sensitive data.

## Security architecture

```text
Client                         Server
  |                               |
  |----- ephemeral X25519 key ---->|
  |<---- ephemeral X25519 key -----|
  |<---- RSA-PSS signature --------|
  |                               |
  | verify pinned RSA public key   |
  | derive X25519 shared secret    | derive X25519 shared secret
  | HKDF-SHA256 session keys       | HKDF-SHA256 session keys
  |                               |
  |----- AES-256-GCM record ------>|
  |<---- AES-256-GCM record -------|
```

| Component | Security responsibility |
|---|---|
| RSA-2048 / RSA-PSS / SHA-256 | Long-term server authentication; signs both ephemeral public keys in the handshake transcript |
| X25519 (ECDHE) | Fresh per-connection key exchange; supports the forward-secrecy design |
| HKDF-SHA256 | Derives separate 256-bit AES keys and 96-bit nonce bases for each direction, bound to the handshake transcript |
| AES-256-GCM | Authenticated encryption of application messages |
| Sequence numbers | Per-direction replay and ordering checks; nonce generation |
| TCP framing | Four-byte length prefixes and bounded reads |
| JSONL logging | Security event records suitable for local analysis and optional SIEM ingestion |

The client trusts a server RSA public key provisioned in advance. The corresponding server private key is password-encrypted in a PEM file. PEM is a key encoding format; the project does not implement an X.509 certificate authority or mutual client authentication.

## Repository layout

```text
secure-communication/
├── crypto/
│   ├── __init__.py
│   ├── ecdhe.py
│   ├── rsa_auth.py
│   ├── key_derivation.py
│   ├── encryption.py
│   └── identity.py
├── protocol/
│   ├── __init__.py
│   ├── framing.py
│   ├── handshake.py
│   └── security_logging.py
├── investigations/
│   ├── __init__.py
│   ├── plaintext_baseline.py
│   ├── impersonation_test.py
│   ├── tampering_test.py
│   ├── replay_test.py
│   └── forward_secrecy_test.py
├── tests/
│   └── test_security.py
├── reports/
│   ├── SECURITY_ASSESSMENT.md
│   └── evidence/
├── client.py
├── server.py
├── requirements.txt
└── .gitignore
```

The following directories are generated locally and should not be committed with secrets or raw session artifacts: `certificates/`, `logs/`, `captures/` and `.venv/`.

## Setup

Requirements: Python 3, Git, the Python `cryptography` and `pytest` packages; tcpdump and Wireshark for network investigation. The lab was developed using Windows with WSL Ubuntu.

From the project root:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

Initialize the server identity once:

```bash
python -m crypto.identity
```

Choose a password when prompted. Retain it privately. The two PEM files are created locally under `certificates/`. Do not publish the private key or password.

## Run the encrypted application

Terminal 1:

```bash
python server.py
```

Terminal 2:

```bash
python client.py
```

Enter a synthetic test message, e.g. `CONFIDENTIAL_LAB_TEST_12345`. The server listens only on `127.0.0.1:5000`. It performs an authenticated key exchange, receives one authenticated message, and returns an encrypted acknowledgement.

## Security investigations

| Investigation | Control evaluated | Lab command / evidence |
|---|---|---|
| Network eavesdropping | AES-GCM confidentiality | Compare encrypted TCP stream with plaintext baseline on port 5001 |
| Server impersonation | RSA-PSS and pinned public key | `python -m investigations.impersonation_test server` / `client` |
| Ciphertext tampering | AES-GCM authentication tag | Start normal server; `python -m investigations.tampering_test` |
| Replay | Strict sequence tracking | `python -m investigations.replay_test server` / `client` |
| Session isolation | Fresh ECDHE secrets and derived keys | `python -m investigations.forward_secrecy_test` |

Each server/client investigation runs in two terminals when indicated. All scripts are for the local lab only.

### Network traffic evidence

In the plaintext baseline, the client's dummy message and the server's response are readable in Wireshark. The encrypted example displays binary handshake and application data rather than the dummy plaintext.

- [Plaintext TCP stream, 52 application bytes](reports/evidence/plaintext-stream.webp)
- [Encrypted TCP stream, 441 application bytes](reports/evidence/encrypted-stream.webp)
- [Additional plaintext test message](reports/evidence/plaintext-custom-message.webp)

The samples differ in response length and include different protocol overhead, so the byte totals are not an isolated encryption-overhead measurement.

See the [Security assessment report](reports/SECURITY_ASSESSMENT.md) for the threat model, evidence, test scope, and limitations.

## Security event monitoring

The application writes structured local JSON Lines to `logs/security_events.jsonl`. A server-side connection ID helps correlate events within that connection.

```bash
tail -f logs/security_events.jsonl
grep '"severity": "WARNING"' logs/security_events.jsonl
```

Events include `connection_opened`, `session_keys_established`, `message_accepted`, `connection_closed`, `message_integrity_failed`, `server_authentication_failed`, `sequence_rejected`, and protocol/connection errors. Logs omit private keys, shared secrets, session keys, passwords, and message plaintext. Authentication and replay investigation alerts are emitted by the applicable investigation scripts.

This JSONL format can be ingested into a SIEM such as Splunk; SIEM integration is an optional future extension, not a completed feature.

## Automated tests

Run the 14-case regression suite from the project root:

```bash
python -m pytest tests -v
```

The suite covers RSA signature validation and rejection, ECDHE agreement and malformed keys, HKDF key separation and transcript binding, bidirectional encryption, tampering, replay, out-of-order records, ciphertext variation, stream framing, and an authenticated-handshake integration test.

## Limitations

- Educational protocol; no formal cryptographic audit or TLS interoperability.
- Server authentication only; the client is not authenticated as an identity.
- The trusted RSA public key must be provisioned securely in advance.
- The normal server is sequential and handles one message per connection.
- Fresh ECDHE keys support forward secrecy, assuming old ephemeral secrets and session keys are inaccessible; the test demonstrates session isolation, not secure memory erasure or a formal proof.
- Traffic metadata and message sizes remain observable.
- Availability, endpoint compromise, denial-of-service resilience, rekeying, certificate lifecycle, production key management, and authenticated session closure are outside the scope.

Use a maintained TLS implementation for real-world secure communication.
