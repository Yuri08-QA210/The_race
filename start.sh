#!/bin/bash
set -e

echo "=== Babel Protocol — Starting ==="

# Load .env if present
if [ -f /app/.env ]; then
    set -a
    while IFS='=' read -r key value; do
        [[ "$key" =~ ^#.*$ ]] && continue
        [[ -z "$key" ]] && continue
        value="${value%\"}"
        value="${value#\"}"
        export "$key=$value"
    done < /app/.env
    set +a
fi

# Defaults
export STAGE1_FLAG="${STAGE1_FLAG:-QA{w4sm_r3v3rs1ng_xxe_00b_ssrf_ch41n}}"
export STAGE2_FLAG="${STAGE2_FLAG:-QA{sst1_f0rg3d_s3ss10n_rc3_ch41n_byp4ss}}"
export FINAL_FLAG="${FINAL_FLAG:-QA{smuggl1ng_r4c3_c0nd1t10n_ful1_syst3m_t4k30v3r}}"
export SECRET_KEY_PART1="${SECRET_KEY_PART1:-qa-s3cr3t-k3y-p4rt1-}"
export SECRET_KEY_PART2="${SECRET_KEY_PART2:-p4rt2-fr0m-d4t4b4s3!}"
export ADMIN_PASSWORD="${ADMIN_PASSWORD:-sup3r_s3cur3_4dm1n!}"
export INTERNAL_TOKEN="${INTERNAL_TOKEN:-qa-internal-smuggle-token-2024-xk9}"
export GRANT_SEED="${GRANT_SEED:-xk9z-seed-2024}"
export INTERNAL_SERVICE_HOST="${INTERNAL_SERVICE_HOST:-127.0.0.1}"
export INTERNAL_SERVICE_PORT="${INTERNAL_SERVICE_PORT:-8888}"
export RACE_WINDOW_MS="${RACE_WINDOW_MS:-3}"
export FLAG_MEMORY_TTL_MS="${FLAG_MEMORY_TTL_MS:-300}"
export SESSION_LIFETIME_MINUTES="${SESSION_LIFETIME_MINUTES:-15}"
export DB_PATH="${DB_PATH:-/var/lib/babel-challenge/portal.db}"
export FLASK_SECRET_KEY="${FLASK_SECRET_KEY:-${SECRET_KEY_PART1}${SECRET_KEY_PART2}}"

# Compile WAT if needed
if [ ! -f /app/stage1-xml/xml_validator.wasm ]; then
    wat2wasm /app/stage1-xml/xml_validator.wat -o /app/stage1-xml/xml_validator.wasm 2>/dev/null || true
fi

# Create directories
mkdir -p /var/lib/babel-challenge /var/log/supervisor /var/log/nginx /var/run

# Init database
python3 -c "
import sys, os
sys.path.insert(0, '/app/stage2-portal')
os.environ.update({
    'SECRET_KEY_PART1': '$SECRET_KEY_PART1',
    'SECRET_KEY_PART2': '$SECRET_KEY_PART2',
    'STAGE2_FLAG': '$STAGE2_FLAG',
    'DB_PATH': '$DB_PATH',
    'ADMIN_PASSWORD': '$ADMIN_PASSWORD',
})
from app import app, init_db
with app.app_context():
    init_db()
print('[+] Database initialized')
" 2>&1 || echo "[!] Database init may have failed"

# Also init stage3 database
python3 -c "
import sys, os
sys.path.insert(0, '/app/stage3-vault')
os.environ.update({
    'FINAL_FLAG': '$FINAL_FLAG',
    'INTERNAL_TOKEN': '$INTERNAL_TOKEN',
    'GRANT_SEED': '$GRANT_SEED',
    'DB_PATH': '/var/lib/babel-challenge/vault.db',
})
from app import app, init_db
with app.app_context():
    init_db()
print('[+] Vault database initialized')
" 2>&1 || echo "[!] Vault database init may have failed"

echo ""
echo "=== Babel Protocol Running ==="
echo ""

exec /usr/bin/supervisord -c /etc/supervisor/conf.d/supervisord.conf
