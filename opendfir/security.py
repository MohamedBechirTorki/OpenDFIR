"""Security layer: RBAC, JWT Authentication, Password Hashing, Evidence Encryption & Hashing."""

import base64
import hashlib
import hmac
import os
import time
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

import bcrypt
import jwt
from cryptography.fernet import Fernet

from opendfir.config import JWT_ALGORITHM, JWT_EXP_SECONDS, JWT_SECRET, VAULT_KEY_PATH, ensure_directories

# Role-Based Access Control (RBAC) Matrix (Chapter 11)
ROLE_PERMISSIONS = {
    "ADMIN": {
        "case:read", "case:write", "case:delete",
        "evidence:read", "evidence:ingest", "evidence:encrypt", "evidence:verify",
        "analysis:run", "rules:manage", "report:generate", "audit:verify", "user:manage",
    },
    "LEAD_INVESTIGATOR": {
        "case:read", "case:write",
        "evidence:read", "evidence:ingest", "evidence:encrypt", "evidence:verify",
        "analysis:run", "rules:manage", "report:generate", "audit:verify",
    },
    "ANALYST": {
        "case:read", "case:write",
        "evidence:read", "evidence:ingest", "evidence:verify",
        "analysis:run", "report:generate",
    },
    "READ_ONLY": {
        "case:read", "evidence:read", "audit:verify",
    },
}


def get_or_create_vault_fernet() -> Fernet:
    """Retrieve or generate the AES/Fernet key used for evidence encryption at rest."""
    ensure_directories()
    env_key = os.environ.get("OPENDFIR_VAULT_KEY")
    if env_key:
        return Fernet(env_key.encode("utf-8"))
    if VAULT_KEY_PATH.exists():
        key = VAULT_KEY_PATH.read_bytes().strip()
    else:
        key = Fernet.generate_key()
        VAULT_KEY_PATH.write_bytes(key)
        try:
            os.chmod(VAULT_KEY_PATH, 0o600)
        except OSError:
            pass
    return Fernet(key)


def compute_file_hashes(file_path: Path) -> Dict[str, Any]:
    """Compute cryptographic SHA-256, SHA-1, MD5 digests and byte size for evidence preservation."""
    sha256 = hashlib.sha256()
    sha1 = hashlib.sha1()
    md5 = hashlib.md5()
    size = 0
    with open(file_path, "rb") as f:
        while chunk := f.read(65536):
            size += len(chunk)
            sha256.update(chunk)
            sha1.update(chunk)
            md5.update(chunk)
    return {
        "sha256": sha256.hexdigest(),
        "sha1": sha1.hexdigest(),
        "md5": md5.hexdigest(),
        "size_bytes": size,
    }


def compute_bytes_hashes(data: bytes) -> Dict[str, Any]:
    """Compute SHA-256, SHA-1, MD5 digests for in-memory bytes."""
    return {
        "sha256": hashlib.sha256(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "md5": hashlib.md5(data).hexdigest(),
        "size_bytes": len(data),
    }


def encrypt_evidence_bytes(raw_bytes: bytes) -> bytes:
    """Encrypt evidence payload with Fernet (AES-128-CBC + HMAC-SHA256)."""
    fernet = get_or_create_vault_fernet()
    return fernet.encrypt(raw_bytes)


def decrypt_evidence_bytes(encrypted_bytes: bytes) -> bytes:
    """Decrypt sealed evidence payload from the forensic vault."""
    fernet = get_or_create_vault_fernet()
    return fernet.decrypt(encrypted_bytes)


def hash_password(password: str) -> str:
    """Hash a user password using bcrypt."""
    salt = bcrypt.gensalt(rounds=10)
    return bcrypt.hashpw(password.encode("utf-8"), salt).decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    """Verify a plaintext password against a bcrypt hash."""
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))
    except Exception:
        return False


def create_access_token(user_id: str, username: str, role: str, full_name: str) -> str:
    """Generate a signed JWT token containing investigator identity and RBAC role."""
    now = int(time.time())
    payload = {
        "sub": user_id,
        "username": username,
        "role": role,
        "full_name": full_name,
        "permissions": sorted(ROLE_PERMISSIONS.get(role, ROLE_PERMISSIONS["READ_ONLY"])),
        "iat": now,
        "exp": now + JWT_EXP_SECONDS,
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def decode_access_token(token: str) -> Optional[Dict[str, Any]]:
    """Decode and validate a JWT access token."""
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except Exception:
        return None


def has_permission(role: str, permission: str) -> bool:
    """Check whether an RBAC role grants the requested permission."""
    perms = ROLE_PERMISSIONS.get(role, set())
    return permission in perms
