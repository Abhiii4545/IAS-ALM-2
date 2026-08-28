import socket
import os
from ciphers import encrypt_aes, decrypt_aes

HOST = '127.0.0.1'
PORT = 5001 # Use 5001 to avoid conflict with ALM-1

# 16-byte key for AES-128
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
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((HOST, PORT))
        s.listen()
        print(f"Server listening on {HOST}:{PORT}")
        
        while True:
            conn, addr = s.accept()
            with conn:
                print(f"\n--- Connected by {addr} ---")
                
                # Receive size of incoming 10KB file from Client
                size_data = conn.recv(1024)
                if not size_data: continue
                file_size = int(size_data.decode('utf-8'))
                conn.sendall(b"OK")
                
                print(f"Receiving {file_size} bytes from Client...")
                ciphertext = recv_all(conn, file_size)
                
                print("\n[Server] 10KB File Received from Client:")
                print(f"Ciphertext (first 200 bytes hex):\n{ciphertext[:200].hex()}...\n")
                
                # Decrypt the 10KB file
                plaintext = decrypt_aes(ciphertext, AES_KEY)
                print(f"Decrypted Plaintext (first 200 chars):\n{plaintext[:200].decode('utf-8', errors='ignore')}...\n")
                
                # Generate 5KB file to send back
                file_5kb = "server_5kb.txt"
                if not os.path.exists(file_5kb):
                    with open(file_5kb, "w") as f:
                        f.write("Server data block 5KB. " * (5120 // 23)) # approx 5KB
                
                with open(file_5kb, "rb") as f:
                    data_5kb = f.read()
                
                # Encrypt the 5KB file
                cipher_5kb = encrypt_aes(data_5kb, AES_KEY)
                
                print("\n[Server] Sending 5KB File to Client:")
                print(f"Plaintext (first 200 chars):\n{data_5kb[:200].decode('utf-8', errors='ignore')}...\n")
                print(f"Ciphertext (first 200 bytes hex):\n{cipher_5kb[:200].hex()}...\n")
                
                # Send size of 5KB cipher
                conn.sendall(str(len(cipher_5kb)).encode('utf-8'))
                conn.recv(1024) # wait for OK
                conn.sendall(cipher_5kb)
                print("5KB file sent successfully.")

if __name__ == "__main__":
    main()
