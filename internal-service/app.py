"""
Babel Internal Configuration Service
Internal-only microservice for configuration distribution.
"""

import os
import time
import random
from datetime import datetime

from flask import Flask, jsonify

app = Flask(__name__)

SECRET_KEY_PART1 = os.environ.get("SECRET_KEY_PART1", "qa-s3cr3t-k3y-p4rt1-")
PORT = int(os.environ.get("PORT", 8888))


@app.route("/")
def index():
    """Service information and key material."""
    return jsonify({
        "service": "babel-internal-config",
        "version": "1.0.0",
        "secret_key_part1": SECRET_KEY_PART1,
        "note": "Internal configuration service - not accessible from external networks",
    }), 200


@app.route("/health")
def health():
    """Health check endpoint."""
    return jsonify({
        "status": "healthy",
        "service": "babel-internal-config",
        "timestamp": datetime.utcnow().isoformat() + "Z",
    }), 200


@app.route("/config")
def config():
    """Internal configuration details."""
    return jsonify({
        "service": "babel-internal-config",
        "version": "1.0.0",
        "secret_key_part1": SECRET_KEY_PART1,
        "environment": os.environ.get("FLASK_ENV", "production"),
        "log_level": os.environ.get("LOG_LEVEL", "INFO"),
        "max_connections": int(os.environ.get("MAX_CONNECTIONS", "100")),
        "session_timeout": int(os.environ.get("SESSION_TIMEOUT", "3600")),
    }), 200


@app.route("/metrics")
def metrics():
    """Fake metrics for monitoring systems."""
    return jsonify({
        "service": "babel-internal-config",
        "metrics": {
            "requests_total": random.randint(10000, 50000),
            "requests_per_second": round(random.uniform(5.0, 25.0), 2),
            "avg_latency_ms": round(random.uniform(0.5, 3.0), 3),
            "memory_usage_mb": round(random.uniform(32, 64), 1),
            "cpu_usage_pct": round(random.uniform(1.0, 8.0), 2),
            "uptime_seconds": int(time.time()),
        },
    }), 200


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=PORT, debug=False)
