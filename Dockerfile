FROM python:3.11-slim

LABEL maintainer="Babel Protocol Team"
LABEL description="Babel Protocol — Enterprise Data Processing Platform"

RUN apt-get update && apt-get install -y --no-install-recommends \
    nginx nodejs npm supervisor curl \
    && rm -rf /var/lib/apt/lists/*

RUN npm install -g wabt

WORKDIR /app

COPY stage1-xml/requirements.txt /tmp/req1.txt
COPY stage2-portal/requirements.txt /tmp/req2.txt
COPY stage3-vault/requirements.txt /tmp/req3.txt
COPY internal-service/requirements.txt /tmp/req4.txt

RUN pip install --no-cache-dir flask==3.0.0 lxml==5.1.0 itsdangerous==2.1.2 werkzeug==3.0.1

COPY stage1-xml/ /app/stage1-xml/
COPY stage2-portal/ /app/stage2-portal/
COPY stage3-vault/ /app/stage3-vault/
COPY internal-service/ /app/internal-service/
COPY nginx/nginx.conf /etc/nginx/nginx.conf
COPY supervisord.conf /etc/supervisor/conf.d/supervisord.conf
COPY start.sh /app/start.sh

# Environment variables (defaults, can be overridden via Render dashboard)
ENV STAGE1_FLAG="QA{w4sm_r3v3rs1ng_xxe_00b_ssrf_ch41n}" \
    STAGE2_FLAG="QA{sst1_f0rg3d_s3ss10n_rc3_ch41n_byp4ss}" \
    FINAL_FLAG="QA{smuggl1ng_r4c3_c0nd1t10n_ful1_syst3m_t4k30v3r}" \
    SECRET_KEY_PART1="qa-s3cr3t-k3y-p4rt1-" \
    SECRET_KEY_PART2="p4rt2-fr0m-d4t4b4s3!" \
    ADMIN_PASSWORD="sup3r_s3cur3_4dm1n!" \
    INTERNAL_TOKEN="qa-internal-smuggle-token-2024-xk9" \
    GRANT_SEED="xk9z-seed-2024" \
    INTERNAL_SERVICE_HOST="127.0.0.1" \
    INTERNAL_SERVICE_PORT="8888" \
    RACE_WINDOW_MS="3" \
    FLAG_MEMORY_TTL_MS="300" \
    SESSION_LIFETIME_MINUTES="15" \
    DB_PATH="/var/lib/babel-challenge/portal.db"

RUN wat2wasm /app/stage1-xml/xml_validator.wat -o /app/stage1-xml/xml_validator.wasm || echo "WAT compile failed - will retry at runtime"

RUN mkdir -p /var/lib/babel-challenge /var/log/supervisor /var/log/nginx /var/run \
    && chmod +x /app/start.sh \
    && rm -f /etc/nginx/sites-enabled/default

EXPOSE 80

HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD curl -f http://localhost/api/health || exit 1

CMD ["/app/start.sh"]
