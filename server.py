import socket
from uuid import uuid4

from cryptography.exceptions import InvalidTag
from crypto.identity import load_server_private_key
from protocol.handshake import server_handshake
from protocol.framing import send_frame, recv_frame
from protocol.security_logging import log_event


HOST = "127.0.0.1"
PORT = 5000


def main():
    rsa_private = load_server_private_key()

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((HOST, PORT))
        server.listen(5)

        print(f"Server listening on {HOST}:{PORT}")

        while True:
            conn, address = server.accept()

            context = {
                "session_id": uuid4().hex,
                "peer_ip": address[0],
                "peer_port": address[1]
            }

            with conn:
                conn.settimeout(10)

                log_event("server", "connection_opened", **context)

                try:
                    channel = server_handshake(conn, rsa_private)

                    log_event(
                        "server", "session_keys_established", **context
                    )

                    packet = recv_frame(conn)
                    message = channel.decrypt(packet)

                    log_event(
                        "server",
                        "message_accepted",
                        message_bytes=len(message),
                        **context
                    )

                    print("Encrypted message accepted.")

                    response = b"Message received securely."
                    send_frame(conn, channel.encrypt(response))

                except InvalidTag:
                    log_event(
                        "server", "message_integrity_failed",
                        severity="WARNING", **context
                    )

                    print("Session rejected: InvalidTag")

                except ValueError as error:
                    event = (
                        "sequence_rejected"
                        if str(error) == "Unexpected sequence number"
                        else "protocol_error"
                    )

                    log_event(
                        "server", event,
                        severity="WARNING", **context
                    )

                    print(f"Session rejected: {error}")

                except OSError as error:
                    log_event(
                        "server", "connection_error",
                        severity="WARNING",
                        error_type=type(error).__name__,
                        **context
                    )

                finally:
                    log_event("server", "connection_closed", **context)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nServer stopped.")