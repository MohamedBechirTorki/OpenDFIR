"""Central configuration for OpenDFIR."""

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("OPENDFIR_DATA_DIR", BASE_DIR / "data"))
VAULT_DIR = DATA_DIR / "vault"
ARTIFACTS_DIR = DATA_DIR / "extracted"
REPORTS_DIR = DATA_DIR / "reports"
SAMPLES_DIR = DATA_DIR / "sample_evidence"
DB_PATH = Path(os.environ.get("OPENDFIR_DB_PATH", DATA_DIR / "opendfir.db"))

RULES_DIR = Path(__file__).resolve().parent / "rules"
YARA_RULES_DIR = RULES_DIR / "yara"
SIGMA_RULES_DIR = RULES_DIR / "sigma"

JWT_SECRET = os.environ.get(
    "OPENDFIR_JWT_SECRET",
    "opendfir-super-secret-forensic-jwt-key-2026-production",
)
JWT_ALGORITHM = "HS256"
JWT_EXP_SECONDS = 86400 * 7

VAULT_KEY_PATH = DATA_DIR / ".vault.key"


def ensure_directories() -> None:
    """Ensure all required storage directories exist."""
    for d in (DATA_DIR, VAULT_DIR, ARTIFACTS_DIR, REPORTS_DIR, SAMPLES_DIR, YARA_RULES_DIR, SIGMA_RULES_DIR):
        d.mkdir(parents=True, exist_ok=True)
