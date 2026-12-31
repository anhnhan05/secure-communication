import socket
import sys

from crypto.identity import (
    load_server_private_key,
    load_trusted_server_public_key
)
from protocol.handshake import client_handshake, server_handshake
from protocol.framing import send_frame, recv_frame
from protocol.security_logging import log_event


HOST = "127.0.0.1"
PORT = 5003


def server():
    private_key = load_server_private_key()

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((HOST, PORT))
        sock.listen(1)

        print("Replay test server listening...")

        conn, address = sock.accept()

        with conn:
            conn.settimeout(10)
            channel = server_handshake(conn, private_key)

            packet = recv_frame(conn)
            message = channel.decrypt(packet)

            print("Original message accepted:", message.decode())

            send_frame(conn, channel.encrypt(b"Message accepted"))

            replayed_packet = recv_frame(conn)

            expected = channel.receive_seq
            received = int.from_bytes(replayed_packet[:8], "big")

            print("Expected sequence:", expected)
            print("Received sequence:", received)

            try:
                channel.decrypt(replayed_packet)

            except ValueError as error:
                if str(error) != "Unexpected sequence number":
                    raise

                log_event(
                    "server",
                    "sequence_rejected",
                    severity="WARNING",
                    scenario="replay_attack",
                    peer_ip=address[0],
                    peer_port=address[1],
                    expected_sequence=expected,
                    received_sequence=received
                )

                print("Replay attack detected!")
                print("Replay attack rejected!")

            else:
                raise AssertionError("Replay attack succeeded")


def client():
    public_key = load_trusted_server_public_key()

    with socket.create_connection((HOST, PORT), timeout=10) as sock:
        channel = client_handshake(sock, public_key)

        packet = channel.encrypt(b"Replay attack test")

        send_frame(sock, packet)

        response = channel.decrypt(recv_frame(sock))
        print("Server response:", response.decode())

        print("Replaying original encrypted packet...")
        send_frame(sock, packet)

        try:
            recv_frame(sock)
        except ConnectionError:
            print("Server closed the connection without a response.")
        else:
            raise AssertionError("Unexpected server response")


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in ("server", "client"):
        raise SystemExit("Usage: replay_test.py server|client")

    if sys.argv[1] == "server":
        server()
    else:
        client()
