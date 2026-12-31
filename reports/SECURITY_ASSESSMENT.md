# Secure Communication Lab — Security Assessment

**Scope:** Local educational cryptographic protocol  
**Environment:** Windows / WSL Ubuntu, loopback TCP, Python, cryptography, Wireshark  
**Assessment type:** Controlled security validation and regression testing  
**Evidence basis:** Supplied Wireshark screenshots, conversation test outputs, and implementation design

## 1. Executive summary

The lab demonstrates how a TLS-inspired protocol combines long-term RSA authentication, ephemeral X25519 key exchange, HKDF-SHA256 session-key derivation, and AES-256-GCM authenticated encryption.

A controlled plaintext-versus-encrypted packet-capture comparison showed that the dummy application message was readable in the plaintext stream, but not visible as readable text in the supplied encrypted stream. A modified encrypted packet was also rejected at the client-observed connection boundary. The project includes additional local investigations, a 14-case Pytest regression suite, and structured security event logging.

This is evidence of expected security behavior in a limited test environment, rather than certification that a custom protocol is secure for production.

## 2. Threat model and scope

**Assets:** Application plaintext, long-term RSA private key, ephemeral private keys, shared secret, session encryption keys, and trusted server public key.

**Modeled adversary:** A party able to capture local test traffic, alter an encrypted record, replay a recorded record, or act as an unauthorized test server with a different RSA identity.

**Trust assumptions:** The legitimate server public key is provisioned securely before connecting; the endpoints and cryptographic library are trustworthy; ephemeral secret material is not intentionally retained after use.

**Excluded:** Unauthorized testing of third-party systems, endpoint compromise, production certificate infrastructure, side-channel resistance, denial-of-service resilience, formal protocol verification, and cryptographic memory zeroization.

## 3. Implemented security controls

| Control | Implementation |
|---|---|
| Server authenticity and handshake integrity | RSA-PSS signature over a fixed protocol context and both X25519 public keys; client verification with a pre-trusted RSA public key |
| Shared-secret establishment | Fresh X25519 private/public key pairs for each connection |
| Key separation | HKDF-SHA256 derives two directional AES keys and two nonce bases |
| Confidentiality and record integrity | AES-256-GCM with a 16-byte authentication tag |
| Nonce uniqueness and replay detection | Per-direction sequence counter; 12-byte nonce base XOR encoded sequence; strict expected sequence check and authenticated record header |
| Input handling | Bounded length-prefixed TCP framing; message-size and per-session record limits |
| Security monitoring | UTC timestamped JSONL events, server session identifiers, peer metadata, and warning severity |

## 4. Investigation results

| ID | Scenario | Expected result | Evidence / status |
|---|---|---|---|
| LAB-01 | Eavesdropping | Plaintext visible without protection; dummy message not visibly exposed in encrypted sample | **Observed.** Three Wireshark screenshots supplied. |
| LAB-02 | Server impersonation | Client rejects an RSA signature made with an unauthorized private key | Investigation script provided; exact server/client result and log record not supplied to this assessment. |
| LAB-03 | Ciphertext tampering | AES-GCM rejects a modified ciphertext and server closes connection | **Client-observed rejection.** One-bit modification and disconnection shown in supplied terminal output. Server-side InvalidTag evidence was not supplied; confirm in server log. |
| LAB-04 | Replay | First record accepted; identical record with sequence 0 rejected when sequence 1 is expected | User reported completing the replay test; exact terminal and JSONL evidence not supplied. |
| LAB-05 | Session isolation / forward secrecy design | Old ciphertext cannot be decrypted with fresh session keys; RSA identity is not the ECDHE secret | Demonstration script provided; exact execution output not supplied. This is not a formal forward-secrecy proof. |
| REG-01 | Automated regression suite | 14 defined tests pass | User reported completion after the Pytest instructions; exact Pytest output was not supplied. |

### LAB-01 — Network eavesdropping

**Method:** Send synthetic data across the plaintext baseline on port 5001 and the authenticated encrypted protocol on port 5000. In Wireshark, follow the respective TCP streams and inspect the reconstructed application bytes.

**Observed evidence:**

![Plaintext TCP stream showing the dummy message](evidence/plaintext-stream.webp)

*Figure 1. The plaintext test exposes the client message and server response. Wireshark reports 52 application-stream bytes.*

![Encrypted TCP stream containing binary handshake and record data](evidence/encrypted-stream.webp)

*Figure 2. The encrypted stream displays binary data rather than readable application text. Wireshark reports 441 application-stream bytes. The screenshot title does not identify a saved capture file; retain the underlying PCAP if available.*

![Second plaintext test with a user-selected dummy message](evidence/plaintext-custom-message.webp)

*Figure 3. A separate plaintext demonstration exposes the user-selected test message and response. Wireshark reports 73 application-stream bytes.*

**Interpretation:** The plaintext baseline reveals application content to a network observer. The encrypted sample hides readable application content. The difference between stream sizes includes handshake frames, authentication tags, sequence fields, and differing response lengths; it is not a standalone performance benchmark. Packet headers, direction, timing, and traffic sizes remain observable.

### LAB-02 — Server impersonation

**Method:** Start the dedicated impersonation server on localhost port 5002 using an independent RSA key pair. Connect a client that has the legitimate server public key.

**Expected outcome:** Signature verification fails. The client terminates without sending application data. The investigation can emit `server_authentication_failed`.

**Security interpretation:** An ECDHE exchange alone would not establish server authenticity. Pinning the expected RSA public key and authenticating the transcript addresses this gap in the modeled scenario. It depends on trustworthy initial key provisioning.

### LAB-03 — Ciphertext tampering

**Method:** Establish a valid session, encrypt a dummy message, flip one bit of ciphertext after the eight-byte sequence header, and send the modified record.

**Observed client output:**

```text
Authenticated connection established.
Original encrypted packet: 00000000000000000b637d100570c1ee62899e74febf9378f81cdc018de343a0de704bb2be14c2fb693f9abcf76a
Tampered encrypted packet: 00000000000000000a637d100570c1ee62899e74febf9378f81cdc018de343a0de704bb2be14c2fb693f9abcf76a
Server closed the connection without a response.
```

The change from `0b` to `0a` represents one modified bit. The client observed connection rejection. To attribute the outcome specifically to AES-GCM tag verification, retain a server-side `InvalidTag` message or the `message_integrity_failed` warning from a repeat run.

### LAB-04 — Replay

**Method:** Establish one legitimate session, accept the first encrypted record, and retransmit the identical record in the same connection.

**Expected outcome:** The valid first record advances the expected sequence number to 1. The replayed record retains sequence number 0 and is rejected before decryption. The test server emits `sequence_rejected` with both sequence numbers.

**Security interpretation:** A replayed record can still carry a valid authentication tag. The sequence check, not AES-GCM alone, rejects the duplicate in this scenario.

### LAB-05 — Session isolation

**Method:** Use the same temporary RSA identity for two sessions with fresh X25519 key pairs. Retain a historical encrypted record, discard old session channel references, and attempt to decrypt the historical record with the new session's keys.

**Expected outcome:** The historical record fails authentication under the new session keys, while new-session messages decrypt successfully.

**Security interpretation:** This demonstrates session isolation and illustrates a design that separates authentication keys from ephemeral key material. It does not prove that historic keys are securely erased, that Python memory cannot retain secrets, or that the custom protocol provides all properties of TLS.

## 5. Security monitoring and SOC relevance

| Event | Interpretation | Suggested investigation |
|---|---|---|
| `server_authentication_failed` | Untrusted signature or server identity | Verify expected trust configuration, peer endpoint, and repeated failures |
| `message_integrity_failed` | Authentication tag validation failure | Correlate with PCAP, connection ID, and other protocol errors; determine malicious vs accidental corruption |
| `sequence_rejected` | Unexpected record sequence | Review expected/received counters and session context |
| `protocol_error` | Invalid protocol input | Inspect the relevant framing or handshake error |
| `connection_error` | Transport failure | Review timing, endpoint, and frequency |
| `session_keys_established` / `message_accepted` | Normal baseline | Compare with warning events to help establish expected behavior |

JSONL events are suitable for further SIEM ingestion, but that integration is outside this documented assessment. Keep raw logs private until reviewed for sensitive metadata.

## 6. Regression test scope

Run:

```bash
python -m pytest tests -v
```

| Test group | Defined cases |
|---|---:|
| RSA signature verification and rejection | 3 |
| ECDHE agreement and malformed public key | 2 |
| HKDF key length, separation, and transcript binding | 2 |
| AES-GCM round trip, tampering, replay, order, and ciphertext variation | 5 |
| Message framing | 1 |
| Authenticated handshake integration | 1 |
| **Total** | **14** |

The suite provides repeatable checks of specified behavior. Retain the terminal summary before claiming that all tests passed; passing a limited suite does not establish complete protocol security.




These standards provide context for the primitives and design concepts; this custom lab does not claim conformity with the TLS specification.
