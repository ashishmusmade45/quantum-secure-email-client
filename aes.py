# from Crypto.Cipher import AES
# from Crypto.Random import get_random_bytes

# # 1. Generate a random 128-bit (16-byte) key
# key = get_random_bytes(16)

# # 2. Create an AES cipher object in EAX mode (gives confidentiality + integrity)
# cipher = AES.new(key, AES.MODE_EAX)

# # 3. Encrypt the plaintext
# plaintext = b"My Secret Message"
# ciphertext, tag = cipher.encrypt_and_digest(plaintext)

# # 4. Show the results (in hexadecimal form)
# print(plaintext.hex())
# print("Key (hex):", key.hex())
# print("Ciphertext (hex):", ciphertext.hex())
# print("Tag (hex):", tag.hex())

# # 5. Decrypt with the same key
# cipher_dec = AES.new(key, AES.MODE_EAX, nonce=cipher.nonce)
# decrypted = cipher_dec.decrypt(ciphertext)

# try:
#     # Verify the tag to ensure message integrity
#     cipher_dec.verify(tag)
#     print("Decrypted message:", decrypted.decode())
# except ValueError:
#     print("Decryption failed: wrong key or tampering!")

# from Crypto.PublicKey import RSA
# from Crypto.Cipher import PKCS1_OAEP

# # 1. Generate an RSA key pair (2048-bit)
# private_key = RSA.generate(2048)
# public_key = private_key.publickey()

# # 2. Encrypt a message using the public key
# message = b"Hello, asymmetric!"
# cipher_encrypt = PKCS1_OAEP.new(public_key)
# ciphertext = cipher_encrypt.encrypt(message)

# # 3. Decrypt the message using the private key
# cipher_decrypt = PKCS1_OAEP.new(private_key)
# plaintext = cipher_decrypt.decrypt(ciphertext)

# print("Original:", message)
# print("Encrypted (hex, first 60 chars):", ciphertext.hex()[:60] + "...")
# print("Decrypted:", plaintext)

# import hmac, hashlib
# key = b"supersecretkey"
# message1 = b"Hello, this is a secret message."
# message2 = b"Hello, this is a secret message"
# hmac_value1 = hmac.new(key, message2, hashlib.sha256).hexdigest()
# hmac_value2= hmac.new(key, message1, hashlib.sha256).hexdigest()

# print("HMAC-SHA256 1 :", hmac_value1)
# print("HMAC-SHA256 2 :", hmac_value2)

# demo_aes_bruteforce.py  (educational only)
# pip install pycryptodome
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
import time

def make_key(k16):
    # k16: integer in [0, 2^16)
    return k16.to_bytes(2,'big') + b'\x00'*14  # 128-bit AES key with only 16 bits of entropy

def encrypt(plaintext, key_bytes):
    cipher = AES.new(key_bytes, AES.MODE_ECB)
    return cipher.encrypt(pad(plaintext, 16))

def decrypt_try(ct, kbytes):
    cipher = AES.new(kbytes, AES.MODE_ECB)
    try:
        pt = unpad(cipher.decrypt(ct), 16)
        return pt
    except:
        return None

# initial method
if __name__ == "__main__":
    plaintext = b"Secret email!"
    # produce toy key
    true_keynum = 0xBEEF
    true_key = make_key(true_keynum)
    ct = encrypt(plaintext, true_key)
    print("Ciphertext (hex):", ct.hex()[:60] + "...")

    start = time.time()
    found = None
    for k in range(0, 2**16):
        kbytes = make_key(k)
        pt = decrypt_try(ct, kbytes)
        if pt is not None:
            print("Found key:", hex(k))
            print("Plaintext:", pt)
            found = k
            break
    end = time.time()
    print("Time (s):", end-start)
