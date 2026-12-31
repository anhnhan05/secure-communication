from hashlib import sha256
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def derive_session_keys(shared_secret, transcript):
    transcript_hash = sha256(transcript).digest()

    key_material = HKDF(
        algorithm=hashes.SHA256(),
        length=88,
        salt=None,
        info=b"SECURE-LAB-V1-session-keys" + transcript_hash
    ).derive(shared_secret)

    return {
        "client_to_server_key": key_material[0:32],
        "server_to_client_key": key_material[32:64],
        "client_to_server_iv": key_material[64:76],
        "server_to_client_iv": key_material[76:88]
    }
