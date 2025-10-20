import json
import socket
import threading
from typing import Tuple

from .crypto_utils import (
    generate_rsa_keypair,
    generate_aes_key,
    encrypt_aes_key_with_rsa,
    decrypt_aes_key_with_rsa,
    encrypt_message,
    decrypt_message,
    compute_hmac,
)


def _send_packet(conn: socket.socket, data: dict):
    raw = json.dumps(data).encode()
    length = len(raw).to_bytes(4, 'big')
    conn.sendall(length + raw)


def _recv_packet(conn: socket.socket) -> dict:
    # Read length prefix
    prefix = conn.recv(4)
    if not prefix:
        raise ConnectionError("Connection closed")
    total = int.from_bytes(prefix, 'big')
    chunks = []
    remaining = total
    while remaining > 0:
        chunk = conn.recv(min(4096, remaining))
        if not chunk:
            raise ConnectionError("Connection closed during read")
        chunks.append(chunk)
        remaining -= len(chunk)
    return json.loads(b''.join(chunks).decode())


def start_server(host: str = '127.0.0.1', port: int = 5000):
    private_key, public_key = generate_rsa_keypair()

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, port))
    srv.listen(1)
    print(f"[Server] Listening on {host}:{port}")
    print(f"[Server] Waiting for client connection...")

    conn, addr = srv.accept()
    print(f"[Server] ✓ Connection from {addr}")
    print(f"[Server] Starting key exchange handshake...")

    # 1) exchange public keys
    print("[Server] → Sending public key to client")
    _send_packet(conn, {"type": "pubkey", "data": public_key.decode()})
    print("[Server] ← Waiting for client's public key")
    pkt = _recv_packet(conn)
    assert pkt.get("type") == "pubkey"
    client_pub_pem = pkt["data"].encode()
    print("[Server] ✓ Received client's public key")

    # 2) receive encrypted AES key from client
    print("[Server] ← Waiting for encrypted AES session key")
    pkt = _recv_packet(conn)
    assert pkt.get("type") == "enc_aes_key"
    enc_aes_key = bytes.fromhex(pkt["data"]) 
    aes_key = decrypt_aes_key_with_rsa(private_key, enc_aes_key)
    print("[Server] ✓ Session key established. Handshake complete!")
    print("[Server] Ready to chat. Type messages below:\n")

    def recv_loop():
        try:
            while True:
                pkt = _recv_packet(conn)
                if pkt.get("type") != "message":
                    continue
                nonce = bytes.fromhex(pkt["nonce"]) 
                ciphertext = bytes.fromhex(pkt["ciphertext"]) 
                tag = bytes.fromhex(pkt["tag"]) 
                hmac_hex = pkt["hmac"]

                print("\n[Server] ← Received encrypted message packet")
                try:
                    plaintext = decrypt_message(aes_key, nonce, ciphertext, tag)
                except Exception as e:
                    print("[Server] ❌ Decryption failed:", e)
                    continue

                # verify HMAC over plaintext
                print("[Server] Verifying HMAC...")
                if compute_hmac(aes_key, plaintext) != hmac_hex:
                    print("[Server] ❌ HMAC verification failed. Message dropped.")
                    continue

                print(f"[Client]: {plaintext}\n")
        except (ConnectionError, OSError):
            print("\n[Server] Connection closed")

    threading.Thread(target=recv_loop, daemon=True).start()

    try:
        while True:
            text = input()
            print(f"[Server] → Sending message...")
            nonce, ciphertext, tag = encrypt_message(aes_key, text)
            hmac_hex = compute_hmac(aes_key, text)
            _send_packet(conn, {
                "type": "message",
                "nonce": nonce.hex(),
                "ciphertext": ciphertext.hex(),
                "tag": tag.hex(),
                "hmac": hmac_hex,
            })
            print(f"[Server] ✓ Message sent\n")
    except (KeyboardInterrupt, EOFError):
        print("\n[Server] Shutting down...")
    finally:
        conn.close()
        srv.close()


def start_client(host: str = '127.0.0.1', port: int = 5000):
    private_key, public_key = generate_rsa_keypair()

    conn = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    print(f"[Client] Connecting to {host}:{port}...")
    conn.connect((host, port))
    print(f"[Client] ✓ Connected to server")
    print(f"[Client] Starting key exchange handshake...")

    # 1) receive server pubkey, send our pubkey
    print("[Client] ← Waiting for server's public key")
    pkt = _recv_packet(conn)
    assert pkt.get("type") == "pubkey"
    server_pub_pem = pkt["data"].encode()
    print("[Client] ✓ Received server's public key")
    print("[Client] → Sending public key to server")
    _send_packet(conn, {"type": "pubkey", "data": public_key.decode()})

    # 2) create and send encrypted AES key
    aes_key = generate_aes_key()
    enc_aes_key = encrypt_aes_key_with_rsa(server_pub_pem, aes_key)
    print("[Client] → Sending encrypted AES session key to server")
    _send_packet(conn, {"type": "enc_aes_key", "data": enc_aes_key.hex()})
    print("[Client] ✓ Session key established. Handshake complete!")
    print("[Client] Ready to chat. Type messages below:\n")

    def recv_loop():
        try:
            while True:
                pkt = _recv_packet(conn)
                if pkt.get("type") != "message":
                    continue
                nonce = bytes.fromhex(pkt["nonce"]) 
                ciphertext = bytes.fromhex(pkt["ciphertext"]) 
                tag = bytes.fromhex(pkt["tag"]) 
                hmac_hex = pkt["hmac"]

                print("\n[Client] ← Received encrypted message packet")
                try:
                    plaintext = decrypt_message(aes_key, nonce, ciphertext, tag)
                except Exception as e:
                    print("[Client] ❌ Decryption failed:", e)
                    continue

                # verify HMAC over plaintext
                print("[Client] Verifying HMAC...")
                if compute_hmac(aes_key, plaintext) != hmac_hex:
                    print("[Client] ❌ HMAC verification failed. Message dropped.")
                    continue

                print(f"[Server]: {plaintext}\n")
        except (ConnectionError, OSError):
            print("\n[Client] Connection closed")

    threading.Thread(target=recv_loop, daemon=True).start()

    try:
        while True:
            text = input()
            print(f"[Client] → Sending message...")
            nonce, ciphertext, tag = encrypt_message(aes_key, text)
            hmac_hex = compute_hmac(aes_key, text)
            _send_packet(conn, {
                "type": "message",
                "nonce": nonce.hex(),
                "ciphertext": ciphertext.hex(),
                "tag": tag.hex(),
                "hmac": hmac_hex,
            })
            print(f"[Client] ✓ Message sent\n")
    except (KeyboardInterrupt, EOFError):
        print("\n[Client] Shutting down...")
    finally:
        conn.close()
