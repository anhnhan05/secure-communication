import socket

from crypto.identity import load_trusted_server_public_key
from protocol.handshake import client_handshake
from protocol.framing import send_frame, recv_frame


HOST = "127.0.0.1"
PORT = 5000


def main():
    trusted_rsa_public = load_trusted_server_public_key()

    message = input("Enter a test message: ").encode()

    with socket.create_connection((HOST, PORT), timeout=10) as client:
        print("Connected to server!")

        channel = client_handshake(client, trusted_rsa_public)

        print("Server authentication successful!")
        print("Session keys established!")

        packet = channel.encrypt(message)

        send_frame(client, packet)

        response = channel.decrypt(recv_frame(client))

        print("Server response:", response.decode())


if __name__ == "__main__":
    main()
