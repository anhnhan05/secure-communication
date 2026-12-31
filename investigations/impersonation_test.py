import socket
import sys

from crypto.rsa_auth import generate_rsa_keypair
from crypto.identity import load_trusted_server_public_key
from protocol.handshake import client_handshake, server_handshake
from protocol.framing import recv_frame
from protocol.security_logging import log_event

HOST = "127.0.0.1"
PORT = 5002


def fake_server():
    fake_private_key, _ = generate_rsa_keypair()

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((HOST, PORT))
        sock.listen(1)

        print("Impersonating server listening...")

        conn, address = sock.accept()

        with conn:
            conn.settimeout(10)

            server_handshake(conn, fake_private_key)

            print("Handshake signed using unauthorized RSA key.")

            try:
                recv_frame(conn)
                print("Unexpected application data received.")
            except ConnectionError:
                print("Client disconnected without sending application data.")


def test_client():
    trusted_public_key = load_trusted_server_public_key()

    with socket.create_connection((HOST, PORT), timeout=10) as sock:
        try:
            client_handshake(sock, trusted_public_key)

        except ValueError as error:
            if str(error) != "Server authentication failed":
                log_event(
                    "client",
                    "server_authentication_failed",
                    severity="WARNING",
                    scenario="server_impersonation",
                    peer_ip=HOST,
                    peer_port=PORT
                ) 
                raise

            print("Server impersonation detected!")
            print("Auimport socket")

        else:
            raise AssertionError("Unauthorized server accepted")


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in ("server", "client"):
        raise SystemExit("Usage: impersonation_test.py server|client")

    if sys.argv[1] == "server":
        fake_server()
    else:
        test_client()
