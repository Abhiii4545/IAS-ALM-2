from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

def encrypt_aes(data: bytes, key: bytes) -> bytes:
    """Encrypt data using AES in CBC mode."""
    cipher = AES.new(key, AES.MODE_CBC)
    ct_bytes = cipher.encrypt(pad(data, AES.block_size))
    # Prepend IV for decryption
    return cipher.iv + ct_bytes

def decrypt_aes(data: bytes, key: bytes) -> bytes:
    """Decrypt data using AES in CBC mode."""
    iv = data[:AES.block_size]
    ct = data[AES.block_size:]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    pt = unpad(cipher.decrypt(ct), AES.block_size)
    return pt
