import socket
import pytest

from secrets import token_bytes
from concurrent.futures import ThreadPoolExecutor
from cryptography.exceptions import InvalidTag

from crypto.rsa_auth import (
    generate_rsa_keypair,
    sign_data,
    verify_signature
)
from crypto.ecdhe import generate_keypair, generate_shared_secret
from crypto.key_derivation import derive_session_keys
from crypto.encryption import SecureChannel
from protocol.framing import send_frame, recv_frame
from protocol.handshake import client_handshake, server_handshake


@pytest.fixture(scope="module")
def rsa_keys():
    return generate_rsa_keypair()


@pytest.fixture
def channels():
    keys = derive_session_keys(token_bytes(32), b"Test transcript")

    client = SecureChannel(
        keys["client_to_server_key"],
        keys["client_to_server_iv"],
        keys["server_to_client_key"],
        keys["server_to_client_iv"]
    )

    server = SecureChannel(
        keys["server_to_client_key"],
        keys["server_to_client_iv"],
        keys["client_to_server_key"],
        keys["client_to_server_iv"]
    )

    return client, server


# RSA authentication

def test_valid_rsa_signature(rsa_keys):
    private, public = rsa_keys
    message = b"Handshake data"
    signature = sign_data(private, message)

    assert verify_signature(public, message, signature)


def test_modified_signed_message(rsa_keys):
    private, public = rsa_keys
    signature = sign_data(private, b"Original")

    assert not verify_signature(public, b"Modified", signature)


def test_wrong_rsa_key(rsa_keys):
    private, _ = rsa_keys
    _, wrong_public = generate_rsa_keypair()

    signature = sign_data(private, b"Handshake")

    assert not verify_signature(
        wrong_public, b"Handshake", signature
    )


# ECDHE

def test_shared_secret():
    private_a, public_a = generate_keypair()
    private_b, public_b = generate_keypair()

    secret_a = generate_shared_secret(private_a, public_b)
    secret_b = generate_shared_secret(private_b, public_a)

    assert secret_a == secret_b
    assert len(secret_a) == 32


def test_invalid_public_key():
    private, _ = generate_keypair()

    with pytest.raises(ValueError):
        generate_shared_secret(private, b"\x00" * 31)


# HKDF

def test_key_derivation():
    keys = derive_session_keys(token_bytes(32), b"Handshake")

    assert len(keys["client_to_server_key"]) == 32
    assert len(keys["server_to_client_key"]) == 32
    assert len(keys["client_to_server_iv"]) == 12
    assert len(keys["server_to_client_iv"]) == 12

    assert (
        keys["client_to_server_key"]
        != keys["server_to_client_key"]
    )


def test_transcript_binding():
    secret = token_bytes(32)

    keys1 = derive_session_keys(secret, b"Handshake 1")
    keys2 = derive_session_keys(secret, b"Handshake 2")

    assert keys1 != keys2


# AES-GCM

def test_encrypted_communication(channels):
    client, server = channels

    packet = client.encrypt(b"Hello server")
    assert server.decrypt(packet) == b"Hello server"

    response = server.encrypt(b"Hello client")
    assert client.decrypt(response) == b"Hello client"


def test_message_tampering(channels):
    client, server = channels

    packet = bytearray(client.encrypt(b"Confidential message"))
    packet[8] ^= 1

    with pytest.raises(InvalidTag):
        server.decrypt(bytes(packet))


def test_replay_attack(channels):
    client, server = channels

    packet = client.encrypt(b"Replay test")
    server.decrypt(packet)

    with pytest.raises(ValueError, match="Unexpected sequence number"):
        server.decrypt(packet)


def test_out_of_order_messages(channels):
    client, server = channels

    client.encrypt(b"First")
    second_packet = client.encrypt(b"Second")

    with pytest.raises(ValueError, match="Unexpected sequence number"):
        server.decrypt(second_packet)


def test_different_ciphertexts(channels):
    client, _ = channels

    first = client.encrypt(b"Same message")
    second = client.encrypt(b"Same message")

    assert first[8:] != second[8:]


# TCP framing

def test_message_framing():
    left, right = socket.socketpair()

    with left, right:
        send_frame(left, b"First")
        send_frame(left, b"Second")

        assert recv_frame(right) == b"First"
        assert recv_frame(right) == b"Second"


# Handshake integration

def test_authenticated_handshake(rsa_keys):
    private, public = rsa_keys

    client_sock, server_sock = socket.socketpair()

    client_sock.settimeout(5)
    server_sock.settimeout(5)

    with ThreadPoolExecutor(max_workers=1) as executor:
        with client_sock, server_sock:
            future = executor.submit(
                server_handshake, server_sock, private
            )

            client = client_handshake(client_sock, public)
            server = future.result(timeout=5)

            packet = client.encrypt(b"Integration test")

            assert server.decrypt(packet) == b"Integration test"
