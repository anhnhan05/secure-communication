from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidSignature


from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidSignature


def generate_rsa_keypair():
    private_key= rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048)

    public_key=private_key.public_key()
    return private_key, public_key 


def sign_data(private_key, data):
    signature = private_key.sign(
        data,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )

    return signature


def verify_signature(public_key, data, signature):
    try:
        public_key.verify(
            signature,
            data,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )

        return True

    except InvalidSignature:
        return False


if __name__ == "__main__":
    private_key, public_key = generate_rsa_keypair()

    message = b"Hello from the server"
    signature = sign_data(private_key, message)

    # Test valid signature
    assert verify_signature(public_key, message, signature)
    print("Valid signature accepted!")

    # Test modified message
    assert not verify_signature(
        public_key, b"Modified message", signature
    )
    print("Modified message rejected!")

    # Test incorrect public key
    _, wrong_public_key = generate_rsa_keypair()
    assert not verify_signature(
        wrong_public_key, message, signature
    )
    print("Incorrect public key rejected!")

    print("All RSA authentication tests passed!")