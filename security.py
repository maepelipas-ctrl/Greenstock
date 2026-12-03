
import os
import base64
import secrets

from dotenv import load_dotenv
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from werkzeug.security import generate_password_hash, check_password_hash

load_dotenv()


# ADDRESS ENCRYPTION

def get_encryption_key():
    key = os.getenv("ADDRESS_ENCRYPTION_KEY")

    if not key:
        raise ValueError("Address encryption key is missing.")

    decoded_key = base64.urlsafe_b64decode(key)

    if len(decoded_key) != 32:
        raise ValueError("Encryption key must be 32 bytes.")

    return decoded_key


def encrypt_address(address):
    key = get_encryption_key()
    aes = AESGCM(key)

    nonce = secrets.token_bytes(12)
    encrypted = aes.encrypt(nonce, address.encode("utf-8"), None)

    return nonce + encrypted


def decrypt_address(encrypted_address):
    key = get_encryption_key()
    aes = AESGCM(key)

    nonce = encrypted_address[:12]
    ciphertext = encrypted_address[12:]

    decrypted = aes.decrypt(nonce, ciphertext, None)

    return decrypted.decode("utf-8")


# PASSWORD HASHING

def hash_password(password):
    return generate_password_hash(password, method="scrypt")


def verify_password(password, password_hash):
    return check_password_hash(password_hash, password)

def hash_security_answer(answer):
    normalized_answer = answer.strip().lower()
    return generate_password_hash(normalized_answer, method="scrypt")


def verify_security_answer(answer, answer_hash):
    normalized_answer = answer.strip().lower()
    return check_password_hash(answer_hash, normalized_answer)