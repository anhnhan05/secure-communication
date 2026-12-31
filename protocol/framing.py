MAX_FRAME_SIZE = 65536


def recv_exact(sock, size):
    data = bytearray()

    while len(data) < size:
        chunk = sock.recv(size - len(data))

        if not chunk:
            raise ConnectionError("Connection closed")

        data.extend(chunk)

    return bytes(data)


def send_frame(sock, payload):
    size = len(payload)

    if not 1 <= size <= MAX_FRAME_SIZE:
        raise ValueError("Invalid frame size")

    header = size.to_bytes(4, "big")

    sock.sendall(header + payload)


def recv_frame(sock):
    header = recv_exact(sock, 4)

    size = int.from_bytes(header, "big")

    if not 1 <= size <= MAX_FRAME_SIZE:
        raise ValueError("Invalid frame size")

    return recv_exact(sock, size)
