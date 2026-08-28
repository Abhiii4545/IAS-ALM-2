import socket
import os
import time
from ciphers import encrypt_aes, decrypt_aes

HOST = '127.0.0.1'
PORT = 5001

AES_KEY = b'Sixteen byte key'

def recv_all(conn, length):
    data = b""
    while len(data) < length:
        packet = conn.recv(length - len(data))
        if not packet:
            break
        data += packet
    return data

def main():
    print("--- AES File Transfer Client ---")
    
    # Generate 10KB file
    file_10kb = "client_10kb.txt"
    if not os.path.exists(file_10kb):
        with open(file_10kb, "w") as f:
            f.write("Client data block 10KB. " * (10240 // 24))
            
    with open(file_10kb, "rb") as f:
        data_10kb = f.read()
        
    print("\n[Client] Preparing 10KB File to send to Server:")
    print(f"Plaintext (first 200 chars):\n{data_10kb[:200].decode('utf-8', errors='ignore')}...\n")
    
    # Encrypt 10KB file
    cipher_10kb = encrypt_aes(data_10kb, AES_KEY)
    print(f"Ciphertext (first 200 bytes hex):\n{cipher_10kb[:200].hex()}...\n")
    
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.connect((HOST, PORT))
        except ConnectionRefusedError:
            print("Server is not running.")
            return
            
        # Send 10KB file size
        s.sendall(str(len(cipher_10kb)).encode('utf-8'))
        s.recv(1024) # Wait for OK
        
        # Send 10KB ciphertext
        s.sendall(cipher_10kb)
        print("10KB file sent to Server.\n")
        
        # Receive 5KB file from Server
        size_data = s.recv(1024)
        if not size_data: return
        file_size = int(size_data.decode('utf-8'))
        s.sendall(b"OK")
        
        print(f"Receiving {file_size} bytes (5KB file) from Server...")
        cipher_5kb = recv_all(s, file_size)
        
        print("\n[Client] 5KB File Received from Server:")
        print(f"Ciphertext (first 200 bytes hex):\n{cipher_5kb[:200].hex()}...\n")
        
        # Decrypt 5KB file
        plaintext_5kb = decrypt_aes(cipher_5kb, AES_KEY)
        print(f"Decrypted Plaintext (first 200 chars):\n{plaintext_5kb[:200].decode('utf-8', errors='ignore')}...\n")
        
        print("Transfer complete.")

if __name__ == "__main__":
    main()
