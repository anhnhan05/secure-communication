import socket
import sys

from protocol.framing import send_frame, recv_frame


HOST = "127.0.0.1"
PORT = 5001


def server():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((HOST, PORT))
        sock.listen(1)

        print(f"Plaintext server listening on {PORT}")

        conn, address = sock.accept()

        with conn:
            conn.settimeout(10)

            message = recv_frame(conn)

            print("Received:", message.decode())

            send_frame(conn, b"Message received.")


def client():
    with socket.create_connection((HOST, PORT), timeout=10) as sock:
        message = b"testing to see if the pcap show this message =))"

        send_frame(sock, message)

        print(recv_frame(sock).decode())


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in ("server", "client"):
        raise SystemExit("Usage: plaintext_baseline.py server|client")

    if sys.argv[1] == "server":
        server()
    else:
        client()
