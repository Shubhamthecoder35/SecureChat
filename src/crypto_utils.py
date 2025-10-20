from Crypto.PublicKey import RSA
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Random import get_random_bytes
from Crypto.Hash import HMAC, SHA256


def generate_rsa_keypair(bits: int = 2048):
    print(f"[Crypto] Generating RSA {bits}-bit keypair...")
    key = RSA.generate(bits)
    print("[Crypto] ✓ RSA keypair generated")
    return key.export_key(), key.publickey().export_key()


def encrypt_aes_key_with_rsa(public_key_pem: bytes, aes_key: bytes) -> bytes:
    print("[Crypto] Encrypting AES key with RSA public key...")
    cipher_rsa = PKCS1_OAEP.new(RSA.import_key(public_key_pem))
    encrypted = cipher_rsa.encrypt(aes_key)
    print(f"[Crypto] ✓ AES key encrypted (size: {len(encrypted)} bytes)")
    return encrypted


def decrypt_aes_key_with_rsa(private_key_pem: bytes, enc_aes_key: bytes) -> bytes:
    print("[Crypto] Decrypting AES key with RSA private key...")
    cipher_rsa = PKCS1_OAEP.new(RSA.import_key(private_key_pem))
    aes_key = cipher_rsa.decrypt(enc_aes_key)
    print(f"[Crypto] ✓ AES key decrypted (size: {len(aes_key)} bytes)")
    return aes_key


def generate_aes_key(size: int = 16) -> bytes:
    print(f"[Crypto] Generating AES session key ({size * 8}-bit)...")
    key = get_random_bytes(size)
    print(f"[Crypto] ✓ AES key generated: {key.hex()[:16]}...")
    return key


def encrypt_message(aes_key: bytes, plaintext: str):
    print(f"[Crypto] Encrypting message: '{plaintext[:50]}{'...' if len(plaintext) > 50 else ''}'")
    cipher = AES.new(aes_key, AES.MODE_EAX)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext.encode())
    print(f"[Crypto] ✓ Message encrypted (ciphertext: {len(ciphertext)} bytes, tag: {len(tag)} bytes)")
    return cipher.nonce, ciphertext, tag


def decrypt_message(aes_key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes) -> str:
    print(f"[Crypto] Decrypting message (ciphertext: {len(ciphertext)} bytes)...")
    cipher = AES.new(aes_key, AES.MODE_EAX, nonce=nonce)
    plaintext = cipher.decrypt_and_verify(ciphertext, tag)
    decoded = plaintext.decode()
    print(f"[Crypto] ✓ Message decrypted & verified: '{decoded[:50]}{'...' if len(decoded) > 50 else ''}'")
    return decoded


def compute_hmac(key: bytes, message: str) -> str:
    print(f"[Crypto] Computing HMAC for message...")
    h = HMAC.new(key, message.encode(), digestmod=SHA256)
    hmac_val = h.hexdigest()
    print(f"[Crypto] ✓ HMAC computed: {hmac_val[:16]}...")
    return hmac_val
