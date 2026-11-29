"""
Encryption for VMware connection passwords at rest.

A scheduled sync connects without a user in the loop, so the password has to
live in the database; it is stored encrypted, like the NOC SNMP credentials.
See app/core/credential_crypto.py for the key derivation.
"""
from app.core.credential_crypto import PURPOSE_VMWARE, decrypt, encrypt


def encrypt_secret(plaintext: str) -> str:
    return encrypt(plaintext, PURPOSE_VMWARE)


def decrypt_secret(ciphertext: str) -> str:
    return decrypt(ciphertext, PURPOSE_VMWARE)
