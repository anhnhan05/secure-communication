import socket

from crypto.identity import load_trusted_server_public_key
from protocol.handshake import client_handshake
from protocol.framing import send_frame, recv_frame
from cryptography.exceptions import InvalidTag

HOST = "127.0.0.1"
PORT = 5000


def main():
    trusted_public_key = load_trusted_server_public_key()

    with socket.create_connection((HOST, PORT), timeout=10) as sock:
        channel = client_handshake(sock, trusted_public_key)

        print("Authenticated connection established.")

        message = b"Message integrity test"
        packet = channel.encrypt(message)

        print("Original encrypted packet:", packet.hex())

        # Modify one bit of the ciphertext
        tampered = bytearray(packet)
        tampered[8] ^= 1

        print("Tampered encrypted packet:", tampered.hex())

        send_frame(sock, bytes(tampered))

        try:
            recv_frame(sock)
        except InvalidTag:
            print("Session rejected: InvalidTag")
            print("Message integrity verification failed!")

        except (ValueError, OSError) as error:
            print(f"Session rejected: {type(error).__name__}")
            print(str(error))

if __name__ == "__main__":
    main()
