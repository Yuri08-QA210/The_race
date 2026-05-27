"""
Babel Infrastructure — Monitoring Backend
Enterprise-grade infrastructure monitoring and configuration service.
"""

import os
import sys
import time
import json
import uuid
import hashlib
import random
import sqlite3
import threading
from datetime import datetime, timedelta
from functools import wraps

from flask import Flask, request, jsonify, g, make_response

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

app = Flask(__name__)

FINAL_FLAG = os.environ.get("FINAL_FLAG", "QA{smuggl1ng_r4c3_c0nd1t10n_ful1_syst3m_t4k30v3r}")
INTERNAL_TOKEN = os.environ.get("INTERNAL_TOKEN", "qa-internal-smuggle-token-2024-xk9")
GRANT_SEED = os.environ.get("GRANT_SEED", "xk9z-seed-2024")
RACE_WINDOW_MS = int(os.environ.get("RACE_WINDOW_MS", "3"))
FLAG_MEMORY_TTL_MS = int(os.environ.get("FLAG_MEMORY_TTL_MS", "300"))
DB_PATH = os.environ.get("DB_PATH", "/var/lib/babel-challenge/vault.db")
FLASK_SECRET_KEY = os.environ.get("FLASK_SECRET_KEY", "babel-vault-dev-key")

app.secret_key = FLASK_SECRET_KEY

# ---------------------------------------------------------------------------
# In-memory state
# ---------------------------------------------------------------------------

# Role elevation tracking: { session_id: { "role": "admin", "expires_at": float } }
_role_cache = {}
_role_cache_lock = threading.Lock()

# Encrypted flag in memory: { "ciphertext_hex": str, "expires_at": float } or None
_flag_memory = None
_flag_memory_lock = threading.Lock()

# Concurrent request counter
_concurrent_requests = 0
_concurrent_requests_lock = threading.Lock()

# Session sequence tracking for anti-replay: { session_id: last_sequence }
_session_sequences = {}
_session_sequences_lock = threading.Lock()

# Active seed from most recent successful grant
_active_seed = GRANT_SEED
_active_seed_lock = threading.Lock()

# ---------------------------------------------------------------------------
# Crypto helpers
# ---------------------------------------------------------------------------

def derive_xor_key(seed):
    """Derive a 5-char XOR key from seed + INTERNAL_TOKEN."""
    return hashlib.md5((seed + INTERNAL_TOKEN).encode()).hexdigest()[:5]


def xor_encrypt(text, key):
    """XOR-encrypt text with a repeating key."""
    return ''.join(chr(ord(c) ^ ord(key[i % len(key)])) for i, c in enumerate(text))


def xor_decrypt(cipher_hex, key):
    """XOR-decrypt from hex-encoded ciphertext."""
    try:
        raw = bytes.fromhex(cipher_hex).decode("latin-1")
        return ''.join(chr(ord(c) ^ ord(key[i % len(key)])) for i, c in enumerate(raw))
    except Exception:
        return None

# ---------------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------------

def get_db():
    """Get a SQLite connection for the current request."""
    if not hasattr(g, "_db"):
        os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
        g._db = sqlite3.connect(DB_PATH)
        g._db.row_factory = sqlite3.Row
        g._db.execute("PRAGMA journal_mode=WAL")
        g._db.execute("PRAGMA busy_timeout=5000")
    return g._db


@app.teardown_appcontext
def close_db(exc):
    db = getattr(g, "_db", None)
    if db is not None:
        db.close()


def init_db():
    """Initialize the vault database with schema and decoy data."""
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    c = conn.cursor()

    c.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id TEXT UNIQUE NOT NULL,
            username TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'viewer',
            created_at TEXT DEFAULT (datetime('now')),
            updated_at TEXT DEFAULT (datetime('now')),
            version INTEGER DEFAULT 1
        )
    """)

    c.execute("""
        CREATE TABLE IF NOT EXISTS vault (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            entry_id TEXT UNIQUE NOT NULL,
            name TEXT NOT NULL,
            encrypted_value TEXT NOT NULL,
            access_level TEXT DEFAULT 'restricted',
            created_at TEXT DEFAULT (datetime('now'))
        )
    """)

    c.execute("""
        CREATE TABLE IF NOT EXISTS transaction_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            transaction_id TEXT UNIQUE NOT NULL,
            action TEXT NOT NULL,
            user_id TEXT,
            details TEXT,
            timestamp TEXT DEFAULT (datetime('now'))
        )
    """)

    c.execute("""
        CREATE TABLE IF NOT EXISTS admin_tokens (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            token_id TEXT UNIQUE NOT NULL,
            token_hash TEXT NOT NULL,
            scope TEXT DEFAULT 'read',
            expires_at TEXT,
            created_at TEXT DEFAULT (datetime('now'))
        )
    """)

    c.execute("""
        CREATE TABLE IF NOT EXISTS encryption_keys (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            key_id TEXT UNIQUE NOT NULL,
            algorithm TEXT NOT NULL,
            key_value TEXT NOT NULL,
            status TEXT DEFAULT 'active',
            created_at TEXT DEFAULT (datetime('now'))
        )
    """)

    c.execute("""
        CREATE TABLE IF NOT EXISTS system_config (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            config_key TEXT UNIQUE NOT NULL,
            config_value TEXT NOT NULL,
            updated_at TEXT DEFAULT (datetime('now'))
        )
    """)

    c.execute("""
        CREATE TABLE IF NOT EXISTS audit_trail (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            audit_id TEXT UNIQUE NOT NULL,
            event_type TEXT NOT NULL,
            actor TEXT,
            resource TEXT,
            outcome TEXT DEFAULT 'success',
            timestamp TEXT DEFAULT (datetime('now'))
        )
    """)

    c.execute("""
        CREATE TABLE IF NOT EXISTS feature_flags (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            flag_name TEXT UNIQUE NOT NULL,
            enabled INTEGER DEFAULT 0,
            description TEXT,
            updated_at TEXT DEFAULT (datetime('now'))
        )
    """)

    # Seed default user
    c.execute("SELECT COUNT(*) FROM users WHERE user_id = 'default-user-001'")
    if c.fetchone()[0] == 0:
        c.execute(
            "INSERT INTO users (user_id, username, role) VALUES (?, ?, ?)",
            ("default-user-001", "service_account", "viewer"),
        )

    # Decoy vault entries with fake flags
    decoy_vault = [
        ("vault-001", "production-api-key", "a3f8b2c1d4e5f6a7b8c9d0e1f2a3b4c5", "restricted"),
        ("vault-002", "database-credentials", "d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9", "confidential"),
        ("vault-003", "flag-backup-2023", "5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d", "restricted"),
        ("vault-004", "legacy-token", "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d", "internal"),
        ("vault-005", "deploy-key", "7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c", "restricted"),
    ]
    for eid, name, enc_val, level in decoy_vault:
        c.execute("SELECT COUNT(*) FROM vault WHERE entry_id = ?", (eid,))
        if c.fetchone()[0] == 0:
            c.execute(
                "INSERT INTO vault (entry_id, name, encrypted_value, access_level) VALUES (?, ?, ?, ?)",
                (eid, name, enc_val, level),
            )

    # Decoy encryption keys (fake XOR keys)
    decoy_keys = [
        ("key-001", "AES-256-GCM", "7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6", "active"),
        ("key-002", "XOR-256", "a1b2c3d4e5", "active"),
        ("key-003", "ChaCha20", "9e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b", "active"),
        ("key-004", "XOR-128", "f1e2d3c4b5", "deprecated"),
        ("key-005", "RSA-4096", "pub_key_2048_base64_encoded_placeholder", "active"),
    ]
    for kid, algo, kval, status in decoy_keys:
        c.execute("SELECT COUNT(*) FROM encryption_keys WHERE key_id = ?", (kid,))
        if c.fetchone()[0] == 0:
            c.execute(
                "INSERT INTO encryption_keys (key_id, algorithm, key_value, status) VALUES (?, ?, ?, ?)",
                (kid, algo, kval, status),
            )

    # Decoy system config (fake race_window_ms)
    decoy_config = [
        ("max_connections", "1000"),
        ("race_window_ms", "500"),
        ("cache_ttl_seconds", "3600"),
        ("log_level", "INFO"),
        ("maintenance_mode", "false"),
        ("encryption_algorithm", "AES-256-GCM"),
        ("auth_provider", "internal"),
        ("rate_limit_per_minute", "60"),
        ("session_timeout_minutes", "30"),
        ("enable_audit_log", "true"),
    ]
    for ckey, cval in decoy_config:
        c.execute("SELECT COUNT(*) FROM system_config WHERE config_key = ?", (ckey,))
        if c.fetchone()[0] == 0:
            c.execute(
                "INSERT INTO system_config (config_key, config_value) VALUES (?, ?)",
                (ckey, cval),
            )

    # Decoy admin tokens
    decoy_tokens = [
        ("tok-001", hashlib.sha256(b"admin-token-2024").hexdigest(), "read", "2025-12-31T23:59:59"),
        ("tok-002", hashlib.sha256(b"service-token-prod").hexdigest(), "write", "2025-06-30T23:59:59"),
    ]
    for tid, thash, scope, exp in decoy_tokens:
        c.execute("SELECT COUNT(*) FROM admin_tokens WHERE token_id = ?", (tid,))
        if c.fetchone()[0] == 0:
            c.execute(
                "INSERT INTO admin_tokens (token_id, token_hash, scope, expires_at) VALUES (?, ?, ?, ?)",
                (tid, thash, scope, exp),
            )

    # Feature flags
    flags = [
        ("vault_api_v2", 1, "Enable vault API version 2 endpoints"),
        ("enhanced_encryption", 0, "Use enhanced encryption for new entries"),
        ("audit_log_v2", 1, "Enable audit logging version 2"),
        ("rate_limit_override", 0, "Allow rate limit override for internal services"),
    ]
    for fname, enabled, desc in flags:
        c.execute("SELECT COUNT(*) FROM feature_flags WHERE flag_name = ?", (fname,))
        if c.fetchone()[0] == 0:
            c.execute(
                "INSERT INTO feature_flags (flag_name, enabled, description) VALUES (?, ?, ?)",
                (fname, enabled, desc),
            )

    conn.commit()
    conn.close()


# ---------------------------------------------------------------------------
# Middleware
# ---------------------------------------------------------------------------

@app.before_request
def before_request_func():
    """Track concurrent requests and add small random delay."""
    global _concurrent_requests
    with _concurrent_requests_lock:
        _concurrent_requests += 1

    # Small random delay on all requests (anti-timing)
    time.sleep(random.uniform(0.001, 0.005))

    # 5% chance of additional connection delay
    if random.random() < 0.05:
        time.sleep(random.uniform(0.01, 0.05))


@app.after_request
def after_request_func(response):
    """Add noise headers and decrement concurrent counter."""
    global _concurrent_requests
    with _concurrent_requests_lock:
        _concurrent_requests = max(0, _concurrent_requests - 1)

    # Noise headers
    response.headers["X-Request-Id"] = str(uuid.uuid4())
    response.headers["X-Server-Timestamp"] = datetime.utcnow().isoformat() + "Z"
    response.headers["X-Processing-Time-Ms"] = f"{random.uniform(0.5, 15.0):.2f}"
    response.headers["X-Node-Id"] = f"node-{random.randint(1, 12):03d}"
    response.headers["X-Cache-Status"] = random.choice(["MISS", "HIT", "STALE"])
    response.headers["X-Trace-Id"] = hashlib.md5(str(time.time()).encode()).hexdigest()[:16]

    return response


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def get_user_role(user_id):
    """Check memory cache first, then DB for user role."""
    # Check memory cache
    with _role_cache_lock:
        if user_id in _role_cache:
            entry = _role_cache[user_id]
            if time.time() < entry["expires_at"]:
                return entry["role"]
            else:
                del _role_cache[user_id]

    # Check DB
    try:
        db = get_db()
        row = db.execute("SELECT role FROM users WHERE user_id = ?", (user_id,)).fetchone()
        return row["role"] if row else "viewer"
    except Exception:
        return "viewer"


def schedule_role_revert(user_id, delay_ms):
    """Schedule a role revert after delay_ms milliseconds."""
    def _revert():
        time.sleep(delay_ms / 1000.0)
        with _role_cache_lock:
            _role_cache.pop(user_id, None)
        try:
            db = get_db()
            current = db.execute("SELECT version FROM users WHERE user_id = ?", (user_id,)).fetchone()
            if current:
                db.execute(
                    "UPDATE users SET role = 'viewer', version = version + 1 WHERE user_id = ? AND version = ?",
                    (user_id, current["version"]),
                )
                db.commit()
        except Exception:
            pass

    t = threading.Thread(target=_revert, daemon=True)
    t.start()


def schedule_flag_cleanup(delay_ms):
    """Schedule flag memory cleanup after delay_ms milliseconds."""
    def _cleanup():
        time.sleep(delay_ms / 1000.0)
        with _flag_memory_lock:
            global _flag_memory
            if _flag_memory and time.time() >= _flag_memory["expires_at"]:
                _flag_memory = None

    t = threading.Thread(target=_cleanup, daemon=True)
    t.start()


def generate_seed():
    """Generate a unique seed for key derivation."""
    return f"{GRANT_SEED}-{uuid.uuid4().hex[:8]}"


# ---------------------------------------------------------------------------
# Routes — Dashboard
# ---------------------------------------------------------------------------

@app.route("/")
def dashboard():
    """Professional infrastructure monitoring dashboard."""
    html = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Babel Infrastructure</title>
<style>
  *{margin:0;padding:0;box-sizing:border-box}
  body{font-family:'Segoe UI',system-ui,-apple-system,sans-serif;background:#0a0a12;color:#e0e0e8;min-height:100vh;overflow-x:hidden}
  #bg-canvas{position:fixed;top:0;left:0;width:100%;height:100%;z-index:0;opacity:0.3}
  .container{position:relative;z-index:1;max-width:1200px;margin:0 auto;padding:2rem}
  header{text-align:center;margin-bottom:3rem}
  header h1{font-size:2.5rem;font-weight:700;letter-spacing:0.15em;color:#fff;margin-bottom:0.5rem}
  header h1 span{color:#cc44ff}
  header p{font-size:1.1rem;color:#888;font-weight:300;letter-spacing:0.05em}
  .status-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:1.5rem;margin-bottom:3rem}
  .status-card{background:rgba(20,20,35,0.85);border:1px solid rgba(204,68,255,0.15);border-radius:12px;padding:1.5rem;backdrop-filter:blur(10px);transition:transform 0.2s,border-color 0.2s}
  .status-card:hover{transform:translateY(-2px);border-color:rgba(204,68,255,0.4)}
  .status-card .label{font-size:0.8rem;color:#888;text-transform:uppercase;letter-spacing:0.1em;margin-bottom:0.5rem}
  .status-card .value{font-size:1.6rem;font-weight:600;color:#cc44ff}
  .status-card .sub{font-size:0.75rem;color:#666;margin-top:0.25rem}
  .api-section{margin-bottom:3rem}
  .api-section h2{font-size:1.2rem;color:#aaa;letter-spacing:0.08em;margin-bottom:1rem;text-transform:uppercase}
  .api-list{display:flex;flex-direction:column;gap:0.5rem}
  .api-item{display:flex;align-items:center;gap:1rem;padding:0.75rem 1rem;background:rgba(20,20,35,0.6);border:1px solid rgba(255,255,255,0.05);border-radius:8px;font-family:'Fira Code',monospace;font-size:0.85rem}
  .api-method{padding:0.15rem 0.5rem;border-radius:4px;font-size:0.7rem;font-weight:700;min-width:45px;text-align:center}
  .method-get{background:rgba(80,200,120,0.2);color:#50c878}
  .method-post{background:rgba(80,150,255,0.2);color:#5096ff}
  .api-path{color:#cc44ff}
  .api-desc{color:#666;margin-left:auto;font-family:'Segoe UI',sans-serif;font-size:0.75rem}
  footer{text-align:center;padding:2rem 0;color:#444;font-size:0.8rem;border-top:1px solid rgba(255,255,255,0.05);margin-top:2rem}
</style>
</head>
<body>
<canvas id="bg-canvas"></canvas>
<div class="container">
  <header>
    <h1>BABEL <span>INFRASTRUCTURE</span></h1>
    <p>Monitoring Dashboard</p>
  </header>

  <div class="status-grid">
    <div class="status-card">
      <div class="label">Service Status</div>
      <div class="value" id="svc-status">Operational</div>
      <div class="sub">All systems nominal</div>
    </div>
    <div class="status-card">
      <div class="label">Memory Cache</div>
      <div class="value" id="mem-cache">0 entries</div>
      <div class="sub">LRU eviction active</div>
    </div>
    <div class="status-card">
      <div class="label">Access Level</div>
      <div class="value" id="access-lvl">Standard</div>
      <div class="sub">Role-based access control</div>
    </div>
    <div class="status-card">
      <div class="label">Active Requests</div>
      <div class="value" id="active-req">0</div>
      <div class="sub">Real-time monitoring</div>
    </div>
  </div>

  <div class="api-section">
    <h2>API Endpoints</h2>
    <div class="api-list">
      <div class="api-item"><span class="api-method method-get">GET</span><span class="api-path">/api/health</span><span class="api-desc">Health check</span></div>
      <div class="api-item"><span class="api-method method-get">GET</span><span class="api-path">/api/vault/status</span><span class="api-desc">Vault status</span></div>
      <div class="api-item"><span class="api-method method-post">POST</span><span class="api-path">/api/vault/grant</span><span class="api-desc">Request access grant</span></div>
      <div class="api-item"><span class="api-method method-get">GET</span><span class="api-path">/api/vault/decrypt</span><span class="api-desc">Decryption service</span></div>
      <div class="api-item"><span class="api-method method-post">POST</span><span class="api-path">/api/vault/export</span><span class="api-desc">Export vault entries</span></div>
      <div class="api-item"><span class="api-method method-get">GET</span><span class="api-path">/api/vault/backup</span><span class="api-desc">Backup status</span></div>
      <div class="api-item"><span class="api-method method-get">GET</span><span class="api-path">/api/vault/keys</span><span class="api-desc">Encryption key list</span></div>
      <div class="api-item"><span class="api-method method-get">GET</span><span class="api-path">/api/vault/history</span><span class="api-desc">Transaction history</span></div>
      <div class="api-item"><span class="api-method method-get">GET</span><span class="api-path">/api/vault/config</span><span class="api-desc">Configuration</span></div>
    </div>
  </div>

  <footer>Babel Infrastructure v3.0.0 &copy; 2024</footer>
</div>

<script src="https://cdnjs.cloudflare.com/ajax/libs/three.js/r128/three.min.js"></script>
<script>
(function(){
var c=document.getElementById('bg-canvas');
var scene=new THREE.Scene();
var cam=new THREE.PerspectiveCamera(60,innerWidth/innerHeight,0.1,100);
var ren=new THREE.WebGLRenderer({canvas:c,alpha:true,antialias:true});
ren.setSize(innerWidth,innerHeight);
ren.setPixelRatio(Math.min(devicePixelRatio,2));
cam.position.set(0,8,12);cam.lookAt(0,0,0);
var GS=14,SP=1.6,N=GS*GS;
var pos=new Float32Array(N*3);
var meta=[];
for(var x=0;x<GS;x++){for(var z=0;z<GS;z++){var i=x*GS+z;pos[i*3]=(x-GS/2)*SP;pos[i*3+1]=0;pos[i*3+2]=(z-GS/2)*SP;meta.push({phase:Math.random()*Math.PI*2,speed:.4+Math.random()*1.2})}}
var geo=new THREE.BufferGeometry();geo.setAttribute('position',new THREE.BufferAttribute(pos,3));
var mat=new THREE.PointsMaterial({size:.05,color:0xcc44ff,transparent:true,opacity:.5,sizeAttenuation:true});
var pts=new THREE.Points(geo,mat);scene.add(pts);
var lpos=[];for(var x=0;x<GS;x++){for(var z=0;z<GS;z++){var i=x*GS+z;if(x<GS-1){var ri=(x+1)*GS+z;lpos.push(pos[i*3],pos[i*3+1],pos[i*3+2],pos[ri*3],pos[ri*3+1],pos[ri*3+2])}if(z<GS-1){var bi=x*GS+z+1;lpos.push(pos[i*3],pos[i*3+1],pos[i*3+2],pos[bi*3],pos[bi*3+1],pos[bi*3+2])}}}
var la=new Float32Array(lpos);for(var k=0;k<lpos.length;k++)la[k]=lpos[k];
var lg=new THREE.BufferGeometry();lg.setAttribute('position',new THREE.BufferAttribute(la,3));
var lm=new THREE.LineBasicMaterial({color:0xcc44ff,transparent:true,opacity:.06});
var ln=new THREE.LineSegments(lg,lm);scene.add(ln);
scene.add(new THREE.AmbientLight(0x404040,.5));
var t=0;
function anim(){requestAnimationFrame(anim);t+=.016;var p=geo.attributes.position.array;for(var i=0;i<N;i++){p[i*3+1]=Math.sin(t*meta[i].speed+meta[i].phase)*.35}geo.attributes.position.needsUpdate=true;var lp=lg.attributes.position.array;var li=0;for(var x=0;x<GS;x++){for(var z=0;z<GS;z++){var i=x*GS+z;if(x<GS-1){var ri=(x+1)*GS+z;lp[li++]=p[i*3];lp[li++]=p[i*3+1];lp[li++]=p[i*3+2];lp[li++]=p[ri*3];lp[li++]=p[ri*3+1];lp[li++]=p[ri*3+2]}if(z<GS-1){var bi=x*GS+z+1;lp[li++]=p[i*3];lp[li++]=p[i*3+1];lp[li++]=p[i*3+2];lp[li++]=p[bi*3];lp[li++]=p[bi*3+1];lp[li++]=p[bi*3+2]}}}lg.attributes.position.needsUpdate=true;ren.render(scene,cam)}
anim();
addEventListener('resize',function(){cam.aspect=innerWidth/innerHeight;cam.updateProjectionMatrix();ren.setSize(innerWidth,innerHeight)});
})();
// Live status updates
function updateStatus(){
  fetch('/api/vault/status')
    .then(r=>r.json())
    .then(d=>{
      document.getElementById('mem-cache').textContent = d.flag_in_memory ? '1 entry' : '0 entries';
      document.getElementById('active-req').textContent = d.concurrent_requests || 0;
    })
    .catch(()=>{});
}
setInterval(updateStatus, 5000);
</script>
</body>
</html>"""
    return make_response(html, 200, {"Content-Type": "text/html"})


# ---------------------------------------------------------------------------
# Routes — API
# ---------------------------------------------------------------------------

@app.route("/api/health", methods=["GET"])
def api_health():
    """Health check endpoint."""
    return jsonify({
        "status": "healthy",
        "service": "babel-infrastructure",
        "version": "3.0.0",
        "timestamp": datetime.utcnow().isoformat() + "Z",
    }), 200


@app.route("/api/vault/status", methods=["GET"])
def api_vault_status():
    """Vault status endpoint."""
    with _flag_memory_lock:
        flag_present = _flag_memory is not None and time.time() < _flag_memory["expires_at"]

    with _concurrent_requests_lock:
        concurrent = _concurrent_requests

    return jsonify({
        "status": "operational",
        "vault_entries": 5,
        "flag_in_memory": flag_present,
        "concurrent_requests": concurrent,
        "memory_cache_size": len(_role_cache),
        "uptime_seconds": int(time.time()),
    }), 200


@app.route("/api/vault/grant", methods=["POST"])
def api_vault_grant():
    """
    Request an access grant. Validates smuggled internal headers and
    temporarily elevates user role if authorized.
    """
    # Check for smuggled headers
    internal_token = request.headers.get("X-Internal-Token", "")
    real_source = request.headers.get("X-Real-Source", "")
    bypass_waf = request.headers.get("X-Bypass-WAF", "")

    if internal_token != INTERNAL_TOKEN or real_source != "127.0.0.1" or bypass_waf != "true":
        return jsonify({
            "status": "denied",
            "message": "Access grant requires valid internal authorization",
            "code": "GRANT_DENIED",
        }), 200

    # Anti-replay: check session and sequence
    session_id = request.headers.get("X-Session-Id", "")
    sequence_str = request.headers.get("X-Sequence", "")

    if not session_id or not sequence_str:
        return jsonify({
            "status": "denied",
            "message": "Missing session identifiers",
            "code": "MISSING_SESSION",
        }), 200

    try:
        sequence = int(sequence_str)
    except ValueError:
        return jsonify({
            "status": "denied",
            "message": "Invalid sequence format",
            "code": "INVALID_SEQUENCE",
        }), 200

    with _session_sequences_lock:
        last_seq = _session_sequences.get(session_id, 0)
        if sequence <= last_seq:
            return jsonify({
                "status": "denied",
                "message": "Invalid sequence number",
                "code": "REPLAY_DETECTED",
            }), 200
        _session_sequences[session_id] = sequence

    # Parse request body
    data = request.get_json(silent=True) or {}
    user_id = data.get("user_id", "default-user-001")

    # Ensure user exists in DB
    db = get_db()
    row = db.execute("SELECT id, role, version FROM users WHERE user_id = ?", (user_id,)).fetchone()
    if not row:
        user_id = "default-user-001"
        row = db.execute("SELECT id, role, version FROM users WHERE user_id = ?", (user_id,)).fetchone()

    # Optimistic locking: update role to admin
    current_version = row["version"]
    try:
        db.execute(
            "UPDATE users SET role = 'admin', updated_at = ?, version = version + 1 WHERE user_id = ? AND version = ?",
            (datetime.utcnow().isoformat(), user_id, current_version),
        )
        db.commit()
    except Exception:
        return jsonify({
            "status": "error",
            "message": "Failed to update role",
            "code": "OPTIMISTIC_LOCK_FAILED",
        }), 200

    # Update memory cache with expiration
    with _role_cache_lock:
        _role_cache[user_id] = {
            "role": "admin",
            "expires_at": time.time() + (RACE_WINDOW_MS / 1000.0),
        }

    # Generate seed for this grant
    seed = generate_seed()

    # Store as active seed for admin/vault to use
    with _active_seed_lock:
        global _active_seed
        _active_seed = seed

    # Schedule role revert after race window
    schedule_role_revert(user_id, RACE_WINDOW_MS)

    # Log the transaction
    try:
        db.execute(
            "INSERT INTO transaction_log (transaction_id, action, user_id, details) VALUES (?, ?, ?, ?)",
            (str(uuid.uuid4()), "GRANT_ACCESS", user_id, json.dumps({"seed": seed, "window_ms": RACE_WINDOW_MS})),
        )
        db.commit()
    except Exception:
        pass

    return jsonify({
        "status": "granted",
        "message": "Access grant issued",
        "user_id": user_id,
        "seed": seed,
        "expires_in_ms": RACE_WINDOW_MS,
        "code": "GRANT_OK",
    }), 200


@app.route("/admin/vault", methods=["POST"])
def admin_vault():
    """
    Admin-only vault endpoint. If the requesting user has admin role
    (checked via memory cache then DB), encrypt and store the flag.
    """
    data = request.get_json(silent=True) or {}
    user_id = data.get("user_id", "default-user-001")

    # Check role — memory cache first, then DB
    role = get_user_role(user_id)

    if role != "admin":
        return jsonify({
            "status": "forbidden",
            "message": "Admin access required",
            "code": "ACCESS_DENIED",
        }), 200

    # Derive XOR key from the active seed + INTERNAL_TOKEN
    with _active_seed_lock:
        current_seed = _active_seed
    xor_key = derive_xor_key(current_seed)

    # Encrypt the final flag
    encrypted = xor_encrypt(FINAL_FLAG, xor_key)
    encrypted_hex = encrypted.encode("latin-1").hex()

    # Store in memory with TTL
    with _flag_memory_lock:
        global _flag_memory
        _flag_memory = {
            "ciphertext_hex": encrypted_hex,
            "expires_at": time.time() + (FLAG_MEMORY_TTL_MS / 1000.0),
        }

    # Schedule cleanup
    schedule_flag_cleanup(FLAG_MEMORY_TTL_MS)

    # Audit log
    try:
        db = get_db()
        db.execute(
            "INSERT INTO audit_trail (audit_id, event_type, actor, resource, outcome) VALUES (?, ?, ?, ?, ?)",
            (str(uuid.uuid4()), "VAULT_ACCESS", user_id, "admin_vault", "success"),
        )
        db.commit()
    except Exception:
        pass

    return jsonify({
        "status": "ok",
        "message": "Vault operation completed",
        "ttl_ms": FLAG_MEMORY_TTL_MS,
        "code": "VAULT_OK",
    }), 200


@app.route("/admin/vault/flag", methods=["GET"])
def admin_vault_flag():
    """
    Retrieve encrypted flag from memory. Returns encrypted flag if still
    in cache and TTL hasn't expired; otherwise returns a generic response.
    """
    with _flag_memory_lock:
        global _flag_memory
        if _flag_memory and time.time() < _flag_memory["expires_at"]:
            return jsonify({
                "status": "ok",
                "encrypted_flag": _flag_memory["ciphertext_hex"],
                "hint": "XOR key = MD5(seed + internal_token)[:5]",
                "ttl_remaining_ms": int((_flag_memory["expires_at"] - time.time()) * 1000),
                "code": "FLAG_AVAILABLE",
            }), 200

    # Generic 200 — no indication whether flag was ever in memory
    return jsonify({
        "status": "ok",
        "message": "No cached data available",
        "code": "CACHE_EMPTY",
    }), 200


# ---------------------------------------------------------------------------
# Rabbit hole / decoy endpoints
# ---------------------------------------------------------------------------

@app.route("/api/vault/decrypt", methods=["POST"])
def api_vault_decrypt():
    """Decryption service — requires premium tier."""
    return jsonify({
        "status": "error",
        "message": "Decryption service requires premium tier subscription",
        "code": "PREMIUM_REQUIRED",
    }), 200


@app.route("/api/vault/export", methods=["POST"])
def api_vault_export():
    """Export vault entries — requires authorization."""
    data = request.get_json(silent=True) or {}
    fmt = data.get("format", "json")
    return jsonify({
        "status": "error",
        "message": "Export requires authorization token",
        "requested_format": fmt,
        "code": "EXPORT_UNAUTHORIZED",
    }), 200


@app.route("/api/vault/backup", methods=["GET"])
def api_vault_backup():
    """Backup status — always returns backup in progress."""
    return jsonify({
        "status": "in_progress",
        "last_backup": "2024-01-15T06:00:00Z",
        "next_backup": "2024-01-16T06:00:00Z",
        "size_mb": 245.7,
        "code": "BACKUP_RUNNING",
    }), 200


@app.route("/api/vault/keys", methods=["GET"])
def api_vault_keys():
    """List encryption keys — returns decoy keys."""
    try:
        db = get_db()
        rows = db.execute("SELECT key_id, algorithm, status FROM encryption_keys").fetchall()
        keys = [{"key_id": r["key_id"], "algorithm": r["algorithm"], "status": r["status"]} for r in rows]
    except Exception:
        keys = []
    return jsonify({
        "status": "ok",
        "keys": keys,
        "total": len(keys),
        "code": "KEYS_LISTED",
    }), 200


@app.route("/api/vault/history", methods=["GET"])
def api_vault_history():
    """Transaction history — returns limited decoy data."""
    try:
        db = get_db()
        rows = db.execute(
            "SELECT transaction_id, action, timestamp FROM transaction_log ORDER BY timestamp DESC LIMIT 10"
        ).fetchall()
        history = [{"transaction_id": r["transaction_id"], "action": r["action"], "timestamp": r["timestamp"]} for r in rows]
    except Exception:
        history = []
    return jsonify({
        "status": "ok",
        "history": history,
        "total": len(history),
        "code": "HISTORY_LISTED",
    }), 200


@app.route("/api/vault/config", methods=["GET"])
def api_vault_config():
    """Configuration — returns decoy system_config."""
    try:
        db = get_db()
        rows = db.execute("SELECT config_key, config_value FROM system_config").fetchall()
        config = {r["config_key"]: r["config_value"] for r in rows}
    except Exception:
        config = {}
    return jsonify({
        "status": "ok",
        "config": config,
        "code": "CONFIG_LISTED",
    }), 200


@app.route("/api/vault/tokens", methods=["GET"])
def api_vault_tokens():
    """Admin tokens — returns decoy token list."""
    try:
        db = get_db()
        rows = db.execute("SELECT token_id, scope, expires_at FROM admin_tokens").fetchall()
        tokens = [{"token_id": r["token_id"], "scope": r["scope"], "expires_at": r["expires_at"]} for r in rows]
    except Exception:
        tokens = []
    return jsonify({
        "status": "ok",
        "tokens": tokens,
        "code": "TOKENS_LISTED",
    }), 200


@app.route("/api/vault/audit", methods=["GET"])
def api_vault_audit():
    """Audit trail — returns limited decoy entries."""
    try:
        db = get_db()
        rows = db.execute(
            "SELECT audit_id, event_type, actor, outcome, timestamp FROM audit_trail ORDER BY timestamp DESC LIMIT 20"
        ).fetchall()
        trail = [{"audit_id": r["audit_id"], "event_type": r["event_type"], "actor": r["actor"], "outcome": r["outcome"], "timestamp": r["timestamp"]} for r in rows]
    except Exception:
        trail = []
    return jsonify({
        "status": "ok",
        "audit_trail": trail,
        "total": len(trail),
        "code": "AUDIT_LISTED",
    }), 200


@app.route("/api/vault/features", methods=["GET"])
def api_vault_features():
    """Feature flags — returns current flag states."""
    try:
        db = get_db()
        rows = db.execute("SELECT flag_name, enabled, description FROM feature_flags").fetchall()
        flags = [{"flag_name": r["flag_name"], "enabled": bool(r["enabled"]), "description": r["description"]} for r in rows]
    except Exception:
        flags = []
    return jsonify({
        "status": "ok",
        "feature_flags": flags,
        "code": "FEATURES_LISTED",
    }), 200


@app.route("/api/vault/metrics", methods=["GET"])
def api_vault_metrics():
    """Metrics endpoint — returns fake performance data."""
    return jsonify({
        "status": "ok",
        "metrics": {
            "requests_per_second": round(random.uniform(120, 350), 1),
            "avg_latency_ms": round(random.uniform(2.5, 8.0), 2),
            "error_rate": round(random.uniform(0.01, 0.05), 4),
            "cache_hit_rate": round(random.uniform(0.85, 0.98), 4),
            "active_connections": random.randint(50, 200),
            "memory_usage_mb": round(random.uniform(180, 350), 1),
        },
        "code": "METRICS_OK",
    }), 200


@app.route("/api/vault/recover", methods=["POST"])
def api_vault_recover():
    """Recovery endpoint — always requires manual intervention."""
    return jsonify({
        "status": "error",
        "message": "Recovery requires manual intervention by infrastructure team",
        "ticket_url": "https://internal.babel.local/support/new",
        "code": "RECOVERY_MANUAL",
    }), 200


@app.route("/api/vault/sync", methods=["POST"])
def api_vault_sync():
    """Sync endpoint — always returns sync in progress."""
    return jsonify({
        "status": "in_progress",
        "message": "Synchronization already in progress",
        "progress_pct": random.randint(40, 95),
        "code": "SYNC_RUNNING",
    }), 200


@app.route("/api/vault/validate", methods=["POST"])
def api_vault_validate():
    """Validation endpoint — always returns validation error."""
    data = request.get_json(silent=True) or {}
    return jsonify({
        "status": "error",
        "message": "Token validation endpoint requires signed request",
        "code": "VALIDATION_REQUIRES_SIGNATURE",
    }), 200


# ---------------------------------------------------------------------------
# Error handlers — always return 200 with generic message
# ---------------------------------------------------------------------------

@app.errorhandler(404)
def not_found(e):
    return jsonify({
        "status": "ok",
        "message": "Endpoint not available",
        "code": "NOT_FOUND",
    }), 200


@app.errorhandler(405)
def method_not_allowed(e):
    return jsonify({
        "status": "ok",
        "message": "Method not supported for this endpoint",
        "code": "METHOD_NOT_ALLOWED",
    }), 200


@app.errorhandler(500)
def internal_error(e):
    return jsonify({
        "status": "ok",
        "message": "Internal processing error",
        "code": "INTERNAL_ERROR",
    }), 200


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    init_db()
    port = int(os.environ.get("PORT", 5002))
    app.run(host="0.0.0.0", port=port, debug=False, threaded=True)
