#!/usr/bin/env python3
"""
email_backend_mysql.py - Simple CLI Email Backend using MySQL
Demonstrates hybrid encryption (AES-GCM + RSA) and digital signatures.

Author: For your FYP (fixed version)
Dependencies: pycryptodome, mysql-connector-python
"""

import os
import getpass
import json
import base64
import time
import sys
from Crypto.PublicKey import RSA
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Random import get_random_bytes
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import PBKDF2
import mysql.connector

PBKDF2_ITER = 200_000  # Key derivation rounds for password protection

# ======== CONFIGURE YOUR DATABASE HERE ==========
# Prefer using environment variables to avoid hardcoding secrets.
# DB_HOST = os.environ.get("EMAIL_DB_HOST", "localhost")
# DB_USER = os.environ.get("EMAIL_DB_USER", "root")
# DB_PASS = os.environ.get("EMAIL_DB_PASSWORD", "")  # set in env, or replace here
# DB_NAME = os.environ.get("EMAIL_DB_NAME", "email_demo")

DB_HOST = "localhost"
DB_USER = "root"
DB_PASS = "your_db_password"  # set in env, or replace here
DB_NAME = "email_demo"

# =================================================


def connect_db():
    """Connect to MySQL, create database if missing, and create required tables."""
    try:
        # initial connection (no database) to ensure DB exists
        tmp_conn = mysql.connector.connect(host=DB_HOST, user=DB_USER, password=DB_PASS)
    except mysql.connector.Error as e:
        print("Failed to connect to MySQL server:", e)
        sys.exit(1)

    tmp_cur = tmp_conn.cursor()
    tmp_cur.execute(f"CREATE DATABASE IF NOT EXISTS `{DB_NAME}` DEFAULT CHARACTER SET 'utf8mb4'")
    tmp_conn.commit()
    tmp_cur.close()
    tmp_conn.close()

    # now connect to the database
    conn = mysql.connector.connect(host=DB_HOST, user=DB_USER, password=DB_PASS, database=DB_NAME)
    # use a non-dictionary cursor for DDL, but we'll create dictionary cursors where needed
    cur = conn.cursor()
    cur.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INT AUTO_INCREMENT PRIMARY KEY,
        username VARCHAR(100) UNIQUE,
        pubkey TEXT,
        privkey_enc LONGTEXT,
        key_size INT
    );
    """)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS emails (
        id INT AUTO_INCREMENT PRIMARY KEY,
        sender VARCHAR(100),
        recipient VARCHAR(100),
        ct LONGTEXT,
        nonce TEXT,
        tag TEXT,
        enc_key TEXT,
        signature TEXT,
        timestamp BIGINT
    );
    """)
    conn.commit()
    cur.close()
    return conn


def encrypt_private_key(priv_pem: bytes, password: str) -> str:
    salt = get_random_bytes(16)
    key = PBKDF2(password, salt, dkLen=32, count=PBKDF2_ITER)
    cipher = AES.new(key, AES.MODE_GCM)
    ct, tag = cipher.encrypt_and_digest(priv_pem)
    payload = {
        "salt": base64.b64encode(salt).decode(),
        "nonce": base64.b64encode(cipher.nonce).decode(),
        "tag": base64.b64encode(tag).decode(),
        "ct": base64.b64encode(ct).decode()
    }
    return json.dumps(payload)


def decrypt_private_key(enc_blob: str, password: str) -> bytes:
    try:
        payload = json.loads(enc_blob)
        salt = base64.b64decode(payload["salt"])
        nonce = base64.b64decode(payload["nonce"])
        tag = base64.b64decode(payload["tag"])
        ct = base64.b64decode(payload["ct"])
        key = PBKDF2(password, salt, dkLen=32, count=PBKDF2_ITER)
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        return cipher.decrypt_and_verify(ct, tag)
    except (ValueError, KeyError, json.JSONDecodeError):
        raise ValueError("Wrong password or corrupted private key.")


class EmailBackend:
    def __init__(self):
        self.conn = connect_db()
        # We'll create dictionary cursors for convenience when fetching rows
        self.cur = self.conn.cursor(dictionary=True)
        self.user = None
        self.privkey_pem = None
        print("\n=== MySQL Email Backend (AES + RSA Demo) ===")
        print("Commands: register, login, send, inbox, read, logout, exit\n")

    def run(self):
        try:
            while True:
                prompt_user = self.user if self.user else "guest"
                cmd = input(f"{prompt_user}> ").strip().lower()
                if cmd == 'exit':
                    break
                if cmd == 'register':
                    self.register()
                elif cmd == 'login':
                    self.login()
                elif cmd == 'logout':
                    self.logout()
                elif cmd == 'send':
                    self.send_email()
                elif cmd == 'inbox':
                    self.inbox()
                elif cmd == 'read':
                    self.read_email()
                elif cmd == '':
                    continue
                else:
                    print("Commands: register, login, send, inbox, read, logout, exit")
        finally:
            # cleanup
            try:
                self.cur.close()
                self.conn.close()
            except Exception:
                pass

    def register(self):
        username = input("Choose username: ").strip()
        if not username:
            print("Username cannot be empty.")
            return
        password = getpass.getpass("Set password: ")
        if not password:
            print("Password cannot be empty.")
            return
        keysize_input = input("RSA key size [2048 default, 512 for demo]: ").strip()
        keysize = int(keysize_input) if keysize_input.isdigit() else 2048
        if keysize < 512:
            print("Key size too small; using 512 minimum.")
            keysize = 512

        print("Generating RSA keypair (this may take a moment)...")
        key = RSA.generate(keysize)
        pub_pem = key.publickey().export_key().decode()
        enc_priv = encrypt_private_key(key.export_key(), password)

        try:
            self.cur.execute(
                "INSERT INTO users (username, pubkey, privkey_enc, key_size) VALUES (%s, %s, %s, %s)",
                (username, pub_pem, enc_priv, keysize)
            )
            self.conn.commit()
            print(f"✅ Registered user '{username}'. RSA-{keysize} keypair created.")
        except mysql.connector.errors.IntegrityError:
            print("Username already exists.")
        except Exception as e:
            print("Error registering user:", e)

    def login(self):
        if self.user:
            print("Already logged in.")
            return
        username = input("Username: ").strip()
        if not username:
            print("Username required.")
            return
        password = getpass.getpass("Password: ")
        self.cur.execute("SELECT privkey_enc FROM users WHERE username=%s", (username,))
        row = self.cur.fetchone()
        if not row:
            print("User not found.")
            return
        try:
            priv_pem = decrypt_private_key(row["privkey_enc"], password)
            # store the decrypted PEM bytes for subsequent operations
            self.user = username
            self.privkey_pem = priv_pem
            print(f"✅ Logged in as {username}")
        except Exception as e:
            print(str(e))

    def logout(self):
        self.user = None
        self.privkey_pem = None
        print("Logged out.")

    def send_email(self):
        if not self.user:
            print("Login first.")
            return
        recipient = input("Recipient: ").strip()
        if not recipient:
            print("Recipient required.")
            return
        # ensure we use a fresh dictionary cursor for this query
        self.cur.execute("SELECT pubkey FROM users WHERE username=%s", (recipient,))
        row = self.cur.fetchone()
        if not row:
            print("Recipient not found.")
            return
        try:
            recipient_pub = RSA.import_key(row["pubkey"].encode())
        except Exception as e:
            print("Recipient public key invalid:", e)
            return

        msg_text = input("Enter message: ")
        if msg_text is None:
            msg_text = ""
        msg = msg_text.encode()

        # AES encrypt
        aes_key = get_random_bytes(32)
        cipher = AES.new(aes_key, AES.MODE_GCM)
        ct, tag = cipher.encrypt_and_digest(msg)

        # RSA encrypt AES key
        enc_key = PKCS1_OAEP.new(recipient_pub).encrypt(aes_key)

        # Sign message (we sign the ciphertext + nonce + enc_key for binding)
        try:
            sender_priv = RSA.import_key(self.privkey_pem)
        except Exception as e:
            print("Your private key is not available or invalid. Login again.")
            self.logout()
            return

        hasher = SHA256.new(ct + cipher.nonce + enc_key)
        signature = pkcs1_15.new(sender_priv).sign(hasher)

        try:
            self.cur.execute("""
                INSERT INTO emails (sender, recipient, ct, nonce, tag, enc_key, signature, timestamp)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
            """, (self.user, recipient,
                  base64.b64encode(ct).decode(),
                  base64.b64encode(cipher.nonce).decode(),
                  base64.b64encode(tag).decode(),
                  base64.b64encode(enc_key).decode(),
                  base64.b64encode(signature).decode(),
                  int(time.time())))
            self.conn.commit()
            print("📧 Email sent and stored securely.")
        except Exception as e:
            print("Failed to store email:", e)

    def inbox(self):
        if not self.user:
            print("Login first.")
            return
        self.cur.execute("SELECT id, sender, timestamp FROM emails WHERE recipient=%s ORDER BY timestamp DESC", (self.user,))
        rows = self.cur.fetchall()
        if not rows:
            print("Inbox empty.")
            return
        print("\nInbox:")
        for r in rows:
            # r is a dict thanks to dictionary cursor
            print(f"ID: {r['id']} | From: {r['sender']} | {time.ctime(r['timestamp'])}")

    def read_email(self):
        if not self.user:
            print("Login first.")
            return
        eid = input("Enter email ID: ").strip()
        if not eid.isdigit():
            print("Invalid email ID.")
            return
        self.cur.execute("SELECT * FROM emails WHERE id=%s AND recipient=%s", (int(eid), self.user))
        row = self.cur.fetchone()
        if not row:
            print("Email not found.")
            return

        # Decode base64 fields
        try:
            ct = base64.b64decode(row["ct"])
            nonce = base64.b64decode(row["nonce"])
            tag = base64.b64decode(row["tag"])
            enc_key = base64.b64decode(row["enc_key"])
            signature = base64.b64decode(row["signature"])
        except Exception as e:
            print("Failed to decode stored email fields:", e)
            return

        # Verify signature (using sender's public key)
        self.cur.execute("SELECT pubkey FROM users WHERE username=%s", (row["sender"],))
        sender_row = self.cur.fetchone()
        if not sender_row:
            print("Sender not found in users table; cannot verify signature.")
            return
        try:
            sender_pub = RSA.import_key(sender_row["pubkey"].encode())
        except Exception as e:
            print("Sender public key invalid:", e)
            return

        hasher = SHA256.new(ct + nonce + enc_key)
        try:
            pkcs1_15.new(sender_pub).verify(hasher, signature)
            print("✅ Signature valid.")
        except (ValueError, TypeError):
            print("❌ Signature invalid.")
            return
        except Exception as e:
            print("Signature verification error:", e)
            return

        # Decrypt AES key with recipient's private key
        try:
            priv = RSA.import_key(self.privkey_pem)
            aes_key = PKCS1_OAEP.new(priv).decrypt(enc_key)
        except Exception as e:
            print("Failed to decrypt AES key. Are you logged in with the correct account/password?", e)
            return

        # Decrypt message
        try:
            cipher = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
            msg = cipher.decrypt_and_verify(ct, tag)
        except Exception as e:
            print("Failed to decrypt or verify message:", e)
            return

        print("\n----- EMAIL -----")
        print(f"From: {row['sender']}")
        print(f"Time: {time.ctime(row['timestamp'])}")
        try:
            print(f"Message: {msg.decode()}")
        except Exception:
            print("Message (binary):", msg)
        print("-----------------\n")


if __name__ == "__main__":
    EmailBackend().run()
