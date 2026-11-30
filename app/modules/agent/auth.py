"""
How an agent proves which machine it is.

Each enrolled agent holds an Ed25519 private key; the server keeps the public
half. Every request carries the agent's id, a timestamp and a signature over

    <timestamp>\n<method>\n<path>\n<sha256 of the body, hex>

so the proof does not depend on where TLS ends: it works behind Traefik, a load
balancer or a reverse proxy without any of them being trusted to say who the
caller is. A signature is accepted within `REPLAY_WINDOW_SECONDS` of its
timestamp, which bounds how long a captured request is worth anything.

Ed25519 rather than an X.509 client certificate: the appliance terminates TLS in
Traefik, so a client certificate would either have to be re-exported to the app
through a header (a header anyone can forge on the other routers) or need a new
port and a firewall rule at every site. The same key can back a client
certificate later if a deployment wants mTLS at the proxy as well.
"""
import base64
import hashlib
import hmac
import secrets
import time
from typing import Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

# How far a request's timestamp may be from the server's clock.
REPLAY_WINDOW_SECONDS = 300

# A signature is 64 bytes; base64 of that is 88 characters.
SIGNATURE_HEADER = "X-Agent-Signature"
TIMESTAMP_HEADER = "X-Agent-Timestamp"
AGENT_HEADER = "X-Agent-Id"


def new_keypair() -> Tuple[str, str]:
    """(private key, public key), both base64 of the raw 32 bytes."""
    private = Ed25519PrivateKey.generate()
    private_raw = private.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_raw = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return base64.b64encode(private_raw).decode(), base64.b64encode(public_raw).decode()


def fingerprint(public_key_b64: str) -> str:
    """What the screen shows and the operator can compare with the agent's file."""
    return hashlib.sha256(base64.b64decode(public_key_b64)).hexdigest()


def canonical(timestamp: str, method: str, path: str, body: bytes) -> bytes:
    digest = hashlib.sha256(body or b"").hexdigest()
    return f"{timestamp}\n{method.upper()}\n{path}\n{digest}".encode()


def sign(private_key_b64: str, timestamp: str, method: str, path: str, body: bytes) -> str:
    private = Ed25519PrivateKey.from_private_bytes(base64.b64decode(private_key_b64))
    signature = private.sign(canonical(timestamp, method, path, body))
    return base64.b64encode(signature).decode()


def verify(public_key_b64: str, timestamp: str, method: str, path: str, body: bytes,
           signature_b64: str, now: Optional[float] = None) -> bool:
    """Whether the signature is this key's, for this request, and recent enough.

    Every failure is the same False: the caller answers 401 without saying which
    part was wrong.
    """
    try:
        sent = int(timestamp)
    except (TypeError, ValueError):
        return False
    if abs((now if now is not None else time.time()) - sent) > REPLAY_WINDOW_SECONDS:
        return False
    try:
        public = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64))
        public.verify(base64.b64decode(signature_b64),
                      canonical(timestamp, method, path, body))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def new_enrollment_token() -> str:
    """A token an installer carries once. 32 bytes, URL-safe, not guessable."""
    return secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    """Only the hash is stored, so a database copy does not hand out enrolments."""
    return hashlib.sha256(token.encode()).hexdigest()


def tokens_equal(a: str, b: str) -> bool:
    """Constant-time comparison, for anything that compares a secret to a stored value."""
    return hmac.compare_digest(a.encode(), b.encode())
