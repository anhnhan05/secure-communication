from crypto.ecdhe import generate_keypair, generate_shared_secret
from crypto.rsa_auth import sign_data, verify_signature
from crypto.key_derivation import derive_session_keys
from crypto.encryption import SecureChannel
from protocol.framing import send_frame, recv_frame


def build_transcript(client_public, server_public):
    if len(client_public) != 32 or len(server_public) != 32:
        raise ValueError("Invalid public key length")

    return b"SECURE-LAB-V1-SERVER-AUTH" + client_public + server_public


def client_handshake(sock, trusted_rsa_public):
    private_key, client_public = generate_keypair()

    send_frame(sock, client_public)

    server_public = recv_frame(sock)
    signature = recv_frame(sock)

    transcript = build_transcript(client_public, server_public)

    if not verify_signature(
        trusted_rsa_public, transcript, signature
    ):
        raise ValueError("Server authentication failed")

    shared_secret = generate_shared_secret(
        private_key, server_public
    )

    keys = derive_session_keys(shared_secret, transcript)

    return SecureChannel(
        keys["client_to_server_key"],
        keys["client_to_server_iv"],
        keys["server_to_client_key"],
        keys["server_to_client_iv"]
    )


def server_handshake(sock, rsa_private):
    client_public = recv_frame(sock)

    private_key, server_public = generate_keypair()

    transcript = build_transcript(client_public, server_public)

    shared_secret = generate_shared_secret(
        private_key, client_public
    )

    signature = sign_data(rsa_private, transcript)

    send_frame(sock, server_public)
    send_frame(sock, signature)

    keys = derive_session_keys(shared_secret, transcript)

    return SecureChannel(
        keys["server_to_client_key"],
        keys["server_to_client_iv"],
        keys["client_to_server_key"],
        keys["client_to_server_iv"]
    )