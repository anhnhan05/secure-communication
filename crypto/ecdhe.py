from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey
)
from cryptography.hazmat.primitives import serialization


def generate_keypair():
    private_key = X25519PrivateKey.generate()

    public_key = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )

    return private_key, public_key


def generate_shared_secret(private_key, peer_public_key):
    peer_key = X25519PublicKey.from_public_bytes(peer_public_key)

    return private_key.exchange(peer_key)