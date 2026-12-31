from pathlib import Path
from getpass import getpass

from cryptography.hazmat.primitives import serialization
from crypto.rsa_auth import generate_rsa_keypair


KEY_DIR = Path(__file__).resolve().parent.parent / "certificates"

PRIVATE_KEY_PATH = KEY_DIR / "server_private.pem"
PUBLIC_KEY_PATH = KEY_DIR / "server_public.pem"


def create_server_identity():
    KEY_DIR.mkdir(exist_ok=True)

    if PRIVATE_KEY_PATH.exists() or PUBLIC_KEY_PATH.exists():
        raise FileExistsError("Server identity already exists")

    password = getpass("Create private key password: ")

    if not password or password != getpass("Confirm password: "):
        raise ValueError("Invalid or mismatched password")

    private_key, public_key = generate_rsa_keypair()

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(
            password.encode()
        )
    )

    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    with PRIVATE_KEY_PATH.open("xb") as file:
        file.write(private_pem)

    with PUBLIC_KEY_PATH.open("xb") as file:
        file.write(public_pem)

    print("Server RSA identity created successfully!")


def load_server_private_key():
    password = getpass("Enter server private key password: ")

    return serialization.load_pem_private_key(
        PRIVATE_KEY_PATH.read_bytes(),
        password=password.encode()
    )


def load_trusted_server_public_key():
    return serialization.load_pem_public_key(
        PUBLIC_KEY_PATH.read_bytes()
    )


if __name__ == "__main__":
    create_server_identity()