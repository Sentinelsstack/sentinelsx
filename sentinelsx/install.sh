#!/usr/bin/env bash
#
# SentinelsX installation script (Linux/macOS, or Windows via Git Bash/WSL).
# Sets up a virtual environment, installs dependencies, initialises the
# encrypted secrets vault and creates the default admin user.
#
# Usage: ./install.sh

set -euo pipefail

# Resolve the project root (the directory that contains this script).
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# The Python package lives in ROOT_DIR; its parent must be importable.
PYTHONPATH_PARENT="$(dirname "${ROOT_DIR}")"
VENV_DIR="${ROOT_DIR}/.venv"

echo "==> SentinelsX installer"
echo "    project root: ${ROOT_DIR}"

# ---------------------------------------------------------------------------
# 1. Create the virtual environment.
# ---------------------------------------------------------------------------
if [ ! -d "${VENV_DIR}" ]; then
    echo "==> Creating virtual environment (.venv)"
    python3 -m venv "${VENV_DIR}"
fi
# shellcheck disable=SC1091
source "${VENV_DIR}/bin/activate"

# ---------------------------------------------------------------------------
# 2. Install Python dependencies.
# ---------------------------------------------------------------------------
echo "==> Installing dependencies from requirements.txt"
pip install --upgrade pip >/dev/null
pip install -r "${ROOT_DIR}/requirements.txt"

# ---------------------------------------------------------------------------
# 3. Create data directories.
# ---------------------------------------------------------------------------
echo "==> Creating data directories"
mkdir -p "${ROOT_DIR}"/data/wordlists "${ROOT_DIR}"/data/payloads \
         "${ROOT_DIR}"/data/profiles "${ROOT_DIR}"/logs "${ROOT_DIR}"/reports

export PYTHONPATH="${PYTHONPATH_PARENT}"

# ---------------------------------------------------------------------------
# 4. Initialise the encrypted vault (prompts for the master password).
# ---------------------------------------------------------------------------
if [ ! -f "${ROOT_DIR}/config/vault.enc" ]; then
    echo "==> Initialising the encrypted secrets vault"
    echo "    (choose a strong master password; you will need it on every run)"
    read -rsp "Master password: " MASTER_PASSWORD
    echo
    read -rsp "Repeat master password: " MASTER_PASSWORD2
    echo
    if [ "${MASTER_PASSWORD}" != "${MASTER_PASSWORD2}" ]; then
        echo "!! Passwords do not match. Aborting." >&2
        exit 1
    fi
    if [ -z "${MASTER_PASSWORD}" ]; then
        echo "!! Password must not be empty. Aborting." >&2
        exit 1
    fi
    python -m sentinelsx.cli.main admin init-vault \
        --master-password "${MASTER_PASSWORD}" >/dev/null
    python -m sentinelsx.cli.main admin generate-keys \
        --master-password "${MASTER_PASSWORD}" >/dev/null
    unset MASTER_PASSWORD MASTER_PASSWORD2
else
    echo "==> Vault already exists, skipping initialisation"
fi

# ---------------------------------------------------------------------------
# 5. Create the default admin user.
# ---------------------------------------------------------------------------
ADMIN_USER="${SENTINELSX_ADMIN_USER:-admin}"
if ! ADMIN_USER="${ADMIN_USER}" python -c "
import os, sys
sys.path.insert(0, os.environ['PYTHONPATH'])
from sentinelsx.core.database import init_db, get_session
from sentinelsx.core.auth import create_user
from sentinelsx.core import auth
init_db()
s = get_session()
if s.query(auth.User).filter_by(username=os.environ['ADMIN_USER']).first() is None:
    sys.exit(1)
"; then
    echo "==> Creating default admin user (${ADMIN_USER})"
    read -rsp "Admin password: " ADMIN_PASSWORD
    echo
    if [ -z "${ADMIN_PASSWORD}" ]; then
        echo "!! Admin password must not be empty. Aborting." >&2
        exit 1
    fi
    ADMIN_USER="${ADMIN_USER}" ADMIN_PASSWORD="${ADMIN_PASSWORD}" python -c "
import os, sys
sys.path.insert(0, os.environ['PYTHONPATH'])
from sentinelsx.core.database import init_db
from sentinelsx.core.auth import create_user
init_db()
create_user(os.environ['ADMIN_USER'], os.environ['ADMIN_PASSWORD'], role='admin')
"
    unset ADMIN_PASSWORD
else
    echo "==> Admin user '${ADMIN_USER}' already exists, skipping"
fi

echo
echo "==> Installation complete."
echo "    Activate:  source ${VENV_DIR}/bin/activate"
echo "    Run:       sentinelsx --help   (or python -m sentinelsx.cli.main --help)"
