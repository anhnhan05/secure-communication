from cryptography.exceptions import InvalidTag

from crypto.rsa_auth import (
    generate_rsa_keypair,
    sign_data,
    verify_signature
)
from crypto.ecdhe import generate_keypair, generate_shared_secret
from crypto.key_derivation import derive_session_keys
from crypto.encryption import SecureChannel
from protocol.handshake import build_transcript


def establish_session(rsa_private, rsa_public):
    client_private, client_public = generate_keypair()
    server_private, server_public = generate_keypair()

    transcript = build_transcript(client_public, server_public)

    signature = sign_data(rsa_private, transcript)

    assert verify_signature(rsa_public, transcript, signature)

    client_secret = generate_shared_secret(
        client_private, server_public
    )

    server_secret = generate_shared_secret(
        server_private, client_public
    )

    client_keys = derive_session_keys(client_secret, transcript)
    server_keys = derive_session_keys(server_secret, transcript)

    assert client_keys == server_keys

    client_channel = SecureChannel(
        client_keys["client_to_server_key"],
        client_keys["client_to_server_iv"],
        client_keys["server_to_client_key"],
        client_keys["server_to_client_iv"]
    )

    server_channel = SecureChannel(
        server_keys["server_to_client_key"],
        server_keys["server_to_client_iv"],
        server_keys["client_to_server_key"],
        server_keys["client_to_server_iv"]
    )

    return client_channel, server_channel, transcript, signature


def main():
    # Temporary RSA identity used for both sessions
    rsa_private, rsa_public = generate_rsa_keypair()

    client1, server1, transcript1, signature1 = establish_session(
        rsa_private, rsa_public
    )

    message = b"Historical confidential message"

    captured_packet = client1.encrypt(message)

    assert server1.decrypt(captured_packet) == message

    print("Session 1 communication successful.")

    # Discard references to the old session channels
    del client1, server1

    # Simulate possession of the long-term RSA private key
    compromised_key = rsa_private

    assert verify_signature(
        compromised_key.public_key(),
        transcript1,
        signature1
    )

    print("Long-term RSA key compromise simulated.")

    # Establish another session with the same RSA identity
    client2, server2, transcript2, _ = establish_session(
        rsa_private, rsa_public
    )

    assert transcript1 != transcript2

    print("Fresh ECDHE handshake established.")

    # Attempt to decrypt historical traffic with new session keys
    try:
        server2.decrypt(captured_packet)
    except InvalidTag:
        print("Historical ciphertext rejected by new session.")
    else:
        raise AssertionError("Historical ciphertext accepted")

    new_packet = client2.encrypt(b"New session message")

    assert server2.decrypt(new_packet) == b"New session message"

    print("Session isolation tests passed!")


if __name__ == "__main__":
    main()
