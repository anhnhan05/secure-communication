from cryptography.hazmat.primitives.ciphers.aead import AESGCM


MAX_MESSAGES = 2**20
MAX_MESSAGE_SIZE = 16384


def create_nonce(iv, sequence_number):
    sequence_bytes = sequence_number.to_bytes(12, "big")

    return bytes(
        a ^ b for a, b in zip(iv, sequence_bytes)
    )


class SecureChannel:
    def __init__(self, send_key, send_iv, receive_key, receive_iv):
        if len(send_key) != 32 or len(receive_key) != 32:
            raise ValueError("Invalid AES-256 key length")

        if len(send_iv) != 12 or len(receive_iv) != 12:
            raise ValueError("Invalid IV length")

        self.sender = AESGCM(send_key)
        self.receiver = AESGCM(receive_key)

        self.send_iv = send_iv
        self.receive_iv = receive_iv

        self.send_seq = 0
        self.receive_seq = 0

    def encrypt(self, plaintext):
        if self.send_seq >= MAX_MESSAGES:
            raise ValueError("Session message limit reached")

        if len(plaintext) > MAX_MESSAGE_SIZE:
            raise ValueError("Message too large")

        header = self.send_seq.to_bytes(8, "big")

        nonce = create_nonce(self.send_iv, self.send_seq)

        ciphertext = self.sender.encrypt(
            nonce, plaintext, header
        )

        self.send_seq += 1

        return header + ciphertext

    def decrypt(self, packet):
        if self.receive_seq >= MAX_MESSAGES:
            raise ValueError("Session message limit reached")

        if not 24 <= len(packet) <= MAX_MESSAGE_SIZE + 24:
            raise ValueError("Invalid packet length")

        header = packet[:8]
        ciphertext = packet[8:]

        sequence_number = int.from_bytes(header, "big")

        if sequence_number != self.receive_seq:
            raise ValueError("Unexpected sequence number")

        nonce = create_nonce(self.receive_iv, sequence_number)

        plaintext = self.receiver.decrypt(
            nonce, ciphertext, header
        )

        self.receive_seq += 1

        return plaintext