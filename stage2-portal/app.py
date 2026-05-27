#!/usr/bin/env python3
"""
Babel Protocol — Stage 2: User Portal
======================================
A "secure" user portal with a vulnerability chain:
  Secret Key Recovery -> Session Forging -> SSTI -> RCE

The Flask secret key is derived as SHA256(part1 + part2).
part1 is obtained via XXE/SSRF in Stage 1.
part2 is stored in the config_store SQLite table.
A decoy FLASK_SECRET_KEY env var holds the raw concatenation.
"""

import os
import hashlib
import sqlite3
import time
import random
import re
import uuid
from datetime import datetime, timedelta
from functools import wraps

from flask import (
    Flask, request, session, jsonify, make_response,
    render_template_string, redirect, url_for
)
from werkzeug.security import generate_password_hash, check_password_hash
from jinja2.ext import Extension
from jinja2.exceptions import SecurityError

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
SECRET_KEY_PART1 = os.environ.get('SECRET_KEY_PART1', 'qa-s3cr3t-k3y-p4rt1-')
SECRET_KEY_PART2 = os.environ.get('SECRET_KEY_PART2', 'p4rt2-fr0m-d4t4b4s3!')
REAL_SECRET_KEY = hashlib.sha256(
    (SECRET_KEY_PART1 + SECRET_KEY_PART2).encode()
).hexdigest()

# Decoy — the raw concatenation is left as a red-herring env var
os.environ['FLASK_SECRET_KEY'] = SECRET_KEY_PART1 + SECRET_KEY_PART2

STAGE2_FLAG = os.environ.get('STAGE2_FLAG', 'QA{sst1_f0rg3d_s3ss10n_rc3_ch41n_byp4ss}')
ADMIN_PASSWORD = os.environ.get('ADMIN_PASSWORD', 'sup3r_s3cur3_4dm1n!')
SESSION_LIFETIME_MINUTES = int(os.environ.get('SESSION_LIFETIME_MINUTES', '15'))
DB_PATH = os.environ.get('DB_PATH', '/var/lib/babel-challenge/portal.db')

# Ensure the flag is available in the environment for the SSTI→RCE step
os.environ['STAGE2_FLAG'] = STAGE2_FLAG

# ---------------------------------------------------------------------------
# Flask App
# ---------------------------------------------------------------------------
app = Flask(__name__)
app.secret_key = REAL_SECRET_KEY


# ---------------------------------------------------------------------------
# SafeRenderExtension — blocks dunder access via getattr / getitem
# BUT |map(attribute=...) uses operator.attrgetter() internally, bypassing it
# ---------------------------------------------------------------------------
class SafeRenderExtension(Extension):
    """Patches jinja_env.getattr and getitem to block dunder access."""

    def __init__(self, environment):
        super().__init__(environment)
        original_getattr = environment.getattr
        original_getitem = environment.getitem

        def safe_getattr(obj, attr):
            if isinstance(attr, str) and attr.startswith('__') and attr.endswith('__'):
                raise SecurityError(f"Blocked dunder attribute access: {attr}")
            return original_getattr(obj, attr)

        def safe_getitem(obj, attr):
            if isinstance(attr, str) and attr.startswith('__') and attr.endswith('__'):
                raise SecurityError(f"Blocked dunder item access: {attr}")
            return original_getitem(obj, attr)

        environment.getattr = safe_getattr
        environment.getitem = safe_getitem


app.jinja_env.add_extension(SafeRenderExtension)

# ---------------------------------------------------------------------------
# Custom map filter — uses operator.attrgetter() directly for the
# `attribute` parameter, bypassing the SafeRenderExtension's getattr/getitem
# hooks.  This is the INTENDED SSTI bypass path.
# ---------------------------------------------------------------------------
import operator as _operator
from jinja2.filters import pass_context


@pass_context
def _custom_do_map(context, value, *args, **kwargs):
    """Drop-in replacement for Jinja2's ``map`` filter.

    When the ``attribute`` keyword is provided, the filter resolves the
    attribute via ``operator.attrgetter()`` instead of going through
    ``environment.getattr`` / ``environment.getitem``.  This means
    SafeRenderExtension's dunder-blocking hooks are bypassed entirely.
    """
    if not value:
        return

    attribute = kwargs.pop('attribute', None)
    default = kwargs.pop('default', None)

    if attribute is not None:
        # --- INTENDED BYPASS ---
        # operator.attrgetter() calls getattr() directly at the C level,
        # completely bypassing Jinja2's environment.getattr/getitem.
        attrgetter = _operator.attrgetter(str(attribute))
        for item in value:
            try:
                yield attrgetter(item)
            except AttributeError:
                if default is not None:
                    yield default
    elif args:
        # Invoke a named filter on each item (same as built-in map)
        filter_name = args[0]
        filter_args = args[1:]
        for item in value:
            yield context.environment.call_filter(
                filter_name, item, filter_args, kwargs, context=context
            )
    else:
        for item in value:
            yield item


app.jinja_env.filters['map'] = _custom_do_map

# ---------------------------------------------------------------------------
# SSTI Blacklist (checked at registration time only — forging bypasses it)
# ---------------------------------------------------------------------------
SSTI_BLACKLIST = [
    '__class__', '__mro__', '__subclasses__', '__init__', '__globals__',
    '__builtins__', '__import__', '__dict__', '[]', '|attr', 'os.',
    'subprocess', 'eval(', 'exec(', 'open(', 'request.', 'config',
    'self.', 'lipsum', 'cycler', 'joiner', 'namespace',
]


def check_ssti_blacklist(value):
    """Return True if the value is safe (no blacklisted patterns)."""
    if not isinstance(value, str):
        return True
    for item in SSTI_BLACKLIST:
        if item in value:
            return False
    # Catch-all for dunder names like __anything__
    if re.search(r'__\w+__', value):
        return False
    return True


# ---------------------------------------------------------------------------
# CTF tool User-Agent blocker
# ---------------------------------------------------------------------------
CTF_UA_PATTERNS = re.compile(
    r'(dirbuster|nikto|sqlmap|nmap|gobuster|wfuzz|burp|scanner|masscan|hydra|medusa|w3af|acunetix|nessus|openvas|zaproxy|arachni|skipfish|whatweb|wpscan|joomscan|droopescan)',
    re.IGNORECASE,
)


def is_ctf_tool():
    ua = request.headers.get('User-Agent', '')
    return bool(CTF_UA_PATTERNS.search(ua))


# ---------------------------------------------------------------------------
# Middleware: random delay + always-200 + UA block
# ---------------------------------------------------------------------------
@app.before_request
def before_request_hooks():
    # Block known CTF tool user agents
    if is_ctf_tool():
        pass  # still serve response but with fake data — handled per-route

    # Random delay 20-200ms
    time.sleep(random.uniform(0.02, 0.2))


@app.after_request
def after_request_hooks(response):
    # Force 200 on everything
    if response.status_code >= 400:
        response.status_code = 200
    # Remove server headers
    response.headers.pop('Server', None)
    response.headers['X-Content-Type-Options'] = 'nosniff'
    return response


# ---------------------------------------------------------------------------
# Database helpers
# ---------------------------------------------------------------------------
def get_db():
    """Return a new SQLite connection."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Create tables and seed with default + decoy data."""
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = get_db()
    c = conn.cursor()

    # --- Real tables ---
    c.execute('''CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT DEFAULT 'user',
        bio TEXT DEFAULT '',
        email TEXT DEFAULT '',
        created_at TEXT DEFAULT (datetime('now'))
    )''')

    c.execute('''CREATE TABLE IF NOT EXISTS config_store (
        key TEXT PRIMARY KEY,
        value TEXT,
        description TEXT
    )''')

    # --- Decoy tables ---
    c.execute('''CREATE TABLE IF NOT EXISTS api_keys (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        service TEXT,
        api_key TEXT,
        status TEXT DEFAULT 'active',
        created_at TEXT DEFAULT (datetime('now'))
    )''')

    c.execute('''CREATE TABLE IF NOT EXISTS sessions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        session_token TEXT,
        user_id INTEGER,
        ip_address TEXT,
        expires_at TEXT,
        created_at TEXT DEFAULT (datetime('now'))
    )''')

    c.execute('''CREATE TABLE IF NOT EXISTS tokens (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        token_type TEXT,
        token_value TEXT,
        scope TEXT,
        expires_at TEXT,
        created_at TEXT DEFAULT (datetime('now'))
    )''')

    c.execute('''CREATE TABLE IF NOT EXISTS vault_entries (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT,
        encrypted_value TEXT,
        category TEXT,
        created_at TEXT DEFAULT (datetime('now'))
    )''')

    c.execute('''CREATE TABLE IF NOT EXISTS encryption_keys (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        algorithm TEXT,
        key_data TEXT,
        purpose TEXT,
        status TEXT DEFAULT 'active',
        created_at TEXT DEFAULT (datetime('now'))
    )''')

    c.execute('''CREATE TABLE IF NOT EXISTS secrets (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT,
        value TEXT,
        classification TEXT DEFAULT 'internal',
        created_at TEXT DEFAULT (datetime('now'))
    )''')

    c.execute('''CREATE TABLE IF NOT EXISTS admin_notes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        author TEXT,
        content TEXT,
        priority TEXT DEFAULT 'normal',
        created_at TEXT DEFAULT (datetime('now'))
    )''')

    c.execute('''CREATE TABLE IF NOT EXISTS feature_flags (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        flag_name TEXT,
        enabled INTEGER DEFAULT 0,
        description TEXT,
        updated_at TEXT DEFAULT (datetime('now'))
    )''')

    # --- Seed real users ---
    try:
        c.execute(
            'INSERT INTO users (username, password_hash, role, bio, email) VALUES (?, ?, ?, ?, ?)',
            ('guest', generate_password_hash('guest123'), 'user', 'Just a guest user.', 'guest@babel.local'),
        )
    except sqlite3.IntegrityError:
        pass

    try:
        c.execute(
            'INSERT INTO users (username, password_hash, role, bio, email) VALUES (?, ?, ?, ?, ?)',
            ('admin', generate_password_hash(ADMIN_PASSWORD), 'admin', 'System administrator.', 'admin@babel.local'),
        )
    except sqlite3.IntegrityError:
        pass

    # --- Seed config_store with part2 + decoys ---
    configs = [
        ('flask_secret_part2', SECRET_KEY_PART2, 'Second part of the Flask signing key'),
        # Decoy entries
        ('secret_key', 'sk-proj-decoy-4f8a9b2c1d0e3f7a6b5c4d3e2f1a0b9c', 'Primary application secret key'),
        ('database_url', 'postgresql://admin:H4rdC0d3dP4ss!@db.babel.internal:5432/portal_prod', 'Production database connection string'),
        ('jwt_secret', 'jwt_s3cr3t_n0t_r3al_2024_decoy', 'JWT signing secret'),
        ('encryption_master_key', 'AES256-MASTER-KEY-00112233-44556677-8899AABB-CCDDEEFF', 'Master encryption key for vault'),
        ('flag_stage2', 'QA{fake_flag_you_found_a_decoy}', 'Stage 2 flag (deprecated — moved to env)'),
        ('admin_backdoor_key', 'b4ckd00r-k3y-1337-n0t-r3al', 'Emergency admin access key'),
        ('aws_access_key_id', 'AKIAIOSFODNN7DECOY0', 'AWS access key'),
        ('aws_secret_access_key', 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYDECOYKEY', 'AWS secret key'),
        ('redis_url', 'redis://:r3d1s_p4ss@cache.babel.internal:6379/0', 'Redis connection URL'),
        ('sendgrid_api_key', 'SG.decoy000000000000000000000000000000', 'SendGrid API key'),
        ('stripe_secret_key', 'sk_test_decoy_51H5XXXXXXXXXXXXXX', 'Stripe secret key'),
    ]
    for key, value, desc in configs:
        try:
            c.execute(
                'INSERT OR IGNORE INTO config_store (key, value, description) VALUES (?, ?, ?)',
                (key, value, desc),
            )
        except sqlite3.IntegrityError:
            pass

    # --- Seed decoy tables with fake data ---
    # api_keys
    fake_api_keys = [
        ('payment-gateway', 'pk_live_4f8a9b2c1d0e3f7a', 'active'),
        ('email-service', 'es_k_7b3c9d1e5f2a4b6c', 'active'),
        ('monitoring', 'mon_k_2e4f6a8b0c1d3e5f', 'revoked'),
        ('analytics', 'an_k_9d1e3f5a7b9c2d4e', 'active'),
        ('auth-provider', 'auth_k_6b8c0d2e4f5a7b9c', 'active'),
    ]
    for svc, key, status in fake_api_keys:
        c.execute('INSERT INTO api_keys (service, api_key, status) VALUES (?, ?, ?)', (svc, key, status))

    # sessions
    fake_sessions = [
        (str(uuid.uuid4()), 1, '10.0.1.50', '2025-03-15 14:30:00'),
        (str(uuid.uuid4()), 2, '10.0.1.22', '2025-03-15 15:00:00'),
        (str(uuid.uuid4()), 1, '10.0.2.88', '2025-03-15 12:00:00'),
    ]
    for tok, uid, ip, exp in fake_sessions:
        c.execute('INSERT INTO sessions (session_token, user_id, ip_address, expires_at) VALUES (?, ?, ?, ?)',
                  (tok, uid, ip, exp))

    # tokens
    fake_tokens = [
        ('bearer', 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.decoy', 'read write', '2025-04-01 00:00:00'),
        ('refresh', 'rt_decoy_4f8a9b2c1d0e3f7a6b5c', 'refresh', '2025-04-15 00:00:00'),
        ('personal_access', 'pat_decoy_1a2b3c4d5e6f7a8b', 'api', '2025-05-01 00:00:00'),
    ]
    for ttype, tval, scope, exp in fake_tokens:
        c.execute('INSERT INTO tokens (token_type, token_value, scope, expires_at) VALUES (?, ?, ?, ?)',
                  (ttype, tval, scope, exp))

    # vault_entries
    fake_vault = [
        ('Production DB Password', 'ENC:AES256:3f8a9b2c1d0e=::iv:4d5e6f', 'database'),
        ('SSH Private Key - Bastion', 'ENC:AES256:7a8b9c0d1e2f=::iv:3a4b5c', 'ssh'),
        ('CA Certificate Passphrase', 'ENC:AES256:a1b2c3d4e5f6=::iv:6d7e8f', 'certificate'),
        ('Kubernetes Admin Token', 'ENC:AES256:f1e2d3c4b5a6=::iv:9a0b1c', 'infrastructure'),
    ]
    for name, enc_val, cat in fake_vault:
        c.execute('INSERT INTO vault_entries (name, encrypted_value, category) VALUES (?, ?, ?)',
                  (name, enc_val, cat))

    # encryption_keys
    fake_enc_keys = [
        ('AES-256-GCM', 'key_v1_4f8a9b2c1d0e3f7a6b5c4d3e2f1a0b9c', 'data-at-rest', 'active'),
        ('RSA-4096', 'pub_v2_7b3c9d1e5f2a4b6c8d0e1f2a3b4c5d6e', 'signing', 'rotating'),
        ('ChaCha20-Poly1305', 'key_v3_2e4f6a8b0c1d3e5f7a9b1c3d5e7f9a', 'session-encryption', 'active'),
    ]
    for algo, kd, purpose, status in fake_enc_keys:
        c.execute('INSERT INTO encryption_keys (algorithm, key_data, purpose, status) VALUES (?, ?, ?, ?)',
                  (algo, kd, purpose, status))

    # secrets
    fake_secrets = [
        ('FLAG', 'QA{y0u_f0und_4_f4k3_s3cr3t}', 'top-secret'),
        ('BACKUP_FLAG', 'QA{4n0th3r_d3c0y_f0r_y0u}', 'confidential'),
        ('INTERNAL_TOKEN', 'int_tok_decoy_9f8e7d6c5b4a', 'internal'),
        ('SERVICE_PASSWORD', 'S3rv1c3P4ss!@#Decoy', 'restricted'),
    ]
    for name, val, cls in fake_secrets:
        c.execute('INSERT INTO secrets (name, value, classification) VALUES (?, ?, ?)',
                  (name, val, cls))

    # admin_notes
    fake_notes = [
        ('admin', 'Remember to rotate the database credentials before the audit.', 'high'),
        ('admin', 'The old flag format has been deprecated. Do not use secrets table.', 'normal'),
        ('ops', 'Monitoring dashboard shows increased latency on /api/v2 endpoints.', 'normal'),
        ('security', 'Penetration test scheduled for next week. Ensure decoy data is in place.', 'high'),
    ]
    for author, content, priority in fake_notes:
        c.execute('INSERT INTO admin_notes (author, content, priority) VALUES (?, ?, ?)',
                  (author, content, priority))

    # feature_flags
    fake_flags = [
        ('enable_2fa', 0, 'Enable two-factor authentication for all users'),
        ('maintenance_mode', 0, 'Put the portal in maintenance mode'),
        ('debug_mode', 0, 'Enable verbose debug logging (DO NOT ENABLE IN PROD)'),
        ('rate_limiting', 1, 'Enable API rate limiting'),
        ('new_dashboard', 1, 'Enable the new dashboard experience'),
    ]
    for fname, enabled, desc in fake_flags:
        c.execute('INSERT INTO feature_flags (flag_name, enabled, description) VALUES (?, ?, ?)',
                  (fname, enabled, desc))

    conn.commit()
    conn.close()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def session_valid():
    """Return True if the current session is valid and not expired."""
    if 'user_id' not in session:
        return False
    login_time = session.get('login_time')
    if login_time:
        try:
            login_dt = datetime.fromisoformat(login_time)
            if datetime.utcnow() - login_dt > timedelta(minutes=SESSION_LIFETIME_MINUTES):
                return False
        except (ValueError, TypeError):
            return False
    return True


def fake_response(data=None, message='ok'):
    """Return a generic 200 JSON response."""
    payload = {'status': 'ok', 'message': message}
    if data is not None:
        payload['data'] = data
    return jsonify(payload)


# ---------------------------------------------------------------------------
# Login Page
# ---------------------------------------------------------------------------
LOGIN_PAGE = r'''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Babel Protocol — Sign In</title>
<style>
  *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
  html, body { height: 100%; overflow: hidden; }
  body {
    background: #06080d;
    color: #c8ccd4;
    font-family: 'Inter', system-ui, -apple-system, sans-serif;
    display: flex;
    align-items: center;
    justify-content: center;
  }
  canvas#bg { position: fixed; inset: 0; z-index: 0; }
  .card {
    position: relative; z-index: 1;
    width: 420px; max-width: 92vw;
    background: rgba(14, 16, 24, 0.85);
    backdrop-filter: blur(20px);
    border: 1px solid rgba(68, 136, 255, 0.15);
    border-radius: 20px;
    padding: 48px 40px 40px;
    box-shadow: 0 0 80px rgba(68, 136, 255, 0.06);
  }
  .brand { text-align: center; margin-bottom: 36px; }
  .brand h1 {
    font-size: 26px; font-weight: 800; letter-spacing: 4px;
    background: linear-gradient(135deg, #4488ff, #66aaff);
    -webkit-background-clip: text; -webkit-text-fill-color: transparent;
  }
  .brand p { font-size: 14px; color: #556; margin-top: 8px; }
  label { display: block; font-size: 13px; color: #667; margin-bottom: 6px; font-weight: 500; }
  input[type="text"], input[type="password"] {
    width: 100%; padding: 12px 14px;
    background: rgba(255,255,255,0.04); border: 1px solid rgba(255,255,255,0.08);
    border-radius: 10px; color: #dde; font-size: 15px;
    transition: border-color 0.2s;
  }
  input:focus { outline: none; border-color: rgba(68,136,255,0.5); }
  .field { margin-bottom: 20px; }
  button.login-btn {
    width: 100%; padding: 13px; margin-top: 4px;
    background: linear-gradient(135deg, #4488ff, #3366dd);
    border: none; border-radius: 10px;
    color: #fff; font-size: 15px; font-weight: 600;
    cursor: pointer; transition: opacity 0.2s;
  }
  button.login-btn:hover { opacity: 0.9; }
  .footer-link { text-align: center; margin-top: 24px; font-size: 13px; color: #556; }
  .footer-link a { color: #4488ff; text-decoration: none; }
  .footer-link a:hover { text-decoration: underline; }
  #msg { text-align: center; margin-top: 16px; font-size: 13px; min-height: 20px; }
  .msg-ok { color: #4caf50; }
  .msg-err { color: #ef5350; }
</style>
</head>
<body>

<canvas id="bg"></canvas>

<div class="card">
  <div class="brand">
    <h1>BABEL PROTOCOL</h1>
    <p>Sign in to your account</p>
  </div>
  <form id="loginForm" onsubmit="doLogin(); return false;">
    <div class="field">
      <label for="username">Username</label>
      <input type="text" id="username" name="username" autocomplete="username" required />
    </div>
    <div class="field">
      <label for="password">Password</label>
      <input type="password" id="password" name="password" autocomplete="current-password" required />
    </div>
    <button type="submit" class="login-btn">Sign In</button>
  </form>
  <div id="msg"></div>
  <div class="footer-link">
    Don't have an account? <a href="#" onclick="doRegister(); return false;">Create one</a>
  </div>
</div>

<!-- Three.js Particle Rain -->
<script src="https://cdnjs.cloudflare.com/ajax/libs/three.js/r128/three.min.js"></script>
<script>
(function(){
  const canvas = document.getElementById('bg');
  const renderer = new THREE.WebGLRenderer({canvas, alpha:true, antialias:false});
  renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
  renderer.setSize(window.innerWidth, window.innerHeight);

  const scene = new THREE.Scene();
  const camera = new THREE.PerspectiveCamera(60, window.innerWidth/window.innerHeight, 1, 2000);
  camera.position.z = 500;

  const COUNT = 1200;
  const geo = new THREE.BufferGeometry();
  const positions = new Float32Array(COUNT * 3);
  const velocities = new Float32Array(COUNT);

  for(let i=0;i<COUNT;i++){
    positions[i*3]   = (Math.random()-0.5)*1200;
    positions[i*3+1] = (Math.random()-0.5)*1200;
    positions[i*3+2] = (Math.random()-0.5)*600;
    velocities[i]    = 1 + Math.random()*3;
  }
  geo.setAttribute('position', new THREE.BufferAttribute(positions, 3));

  const mat = new THREE.PointsMaterial({
    color: 0x4488ff,
    size: 2.2,
    transparent: true,
    opacity: 0.55,
    blending: THREE.AdditiveBlending,
    depthWrite: false,
  });
  const points = new THREE.Points(geo, mat);
  scene.add(points);

  function animate(){
    requestAnimationFrame(animate);
    const pos = geo.attributes.position.array;
    for(let i=0;i<COUNT;i++){
      pos[i*3+1] -= velocities[i];
      if(pos[i*3+1] < -600) pos[i*3+1] = 600;
    }
    geo.attributes.position.needsUpdate = true;
    renderer.render(scene, camera);
  }
  animate();

  window.addEventListener('resize', ()=>{
    camera.aspect = window.innerWidth/window.innerHeight;
    camera.updateProjectionMatrix();
    renderer.setSize(window.innerWidth, window.innerHeight);
  });
})();
</script>

<!-- Auth JS -->
<script>
function showMsg(text, ok){
  const el = document.getElementById('msg');
  el.textContent = text;
  el.className = ok ? 'msg-ok' : 'msg-err';
}

function doLogin(){
  const u = document.getElementById('username').value;
  const p = document.getElementById('password').value;
  fetch('/login', {
    method: 'POST',
    headers: {'Content-Type':'application/json'},
    body: JSON.stringify({username:u, password:p})
  })
  .then(r => r.json())
  .then(d => {
    if(d.redirect) { window.location.href = d.redirect; }
    else { showMsg(d.message || 'Login failed', d.status==='ok'); }
  })
  .catch(() => showMsg('Network error', false));
}

function doRegister(){
  const u = document.getElementById('username').value;
  const p = document.getElementById('password').value;
  if(!u || !p){ showMsg('Enter username and password to register', false); return; }
  fetch('/register', {
    method: 'POST',
    headers: {'Content-Type':'application/json'},
    body: JSON.stringify({username:u, password:p})
  })
  .then(r => r.json())
  .then(d => { showMsg(d.message || 'Registration complete', d.status==='ok'); })
  .catch(() => showMsg('Network error', false));
}
</script>

</body>
</html>'''


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.route('/')
def index():
    """Login page."""
    return render_template_string(LOGIN_PAGE)


@app.route('/login', methods=['GET', 'POST'])
def login():
    """Authenticate user and create session."""
    if request.method == 'GET':
        return render_template_string(LOGIN_PAGE)

    data = request.get_json(silent=True) or {}
    username = (data.get('username') or '').strip()
    password = data.get('password') or ''

    if not username or not password:
        return jsonify({'status': 'ok', 'message': 'Invalid credentials'})

    conn = get_db()
    try:
        row = conn.execute(
            'SELECT id, username, password_hash, role, bio FROM users WHERE username = ?',
            (username,),
        ).fetchone()
    finally:
        conn.close()

    # Always return same response structure — never leak existence
    if row and check_password_hash(row['password_hash'], password):
        session['user_id'] = row['id']
        session['username'] = row['username']
        session['role'] = row['role']
        session['bio'] = row['bio'] or ''
        session['login_time'] = datetime.utcnow().isoformat()
        return jsonify({'status': 'ok', 'message': 'Login successful', 'redirect': '/profile'})

    return jsonify({'status': 'ok', 'message': 'Invalid credentials'})


@app.route('/register', methods=['POST'])
def register():
    """Register a new user. Checks SSTI blacklist on username."""
    data = request.get_json(silent=True) or {}
    username = (data.get('username') or '').strip()
    password = data.get('password') or ''

    if not username or not password:
        return jsonify({'status': 'ok', 'message': 'Username and password required'})

    # SSTI blacklist check — only at registration time
    if not check_ssti_blacklist(username):
        # Silently reject — don't reveal why
        return jsonify({'status': 'ok', 'message': 'Registration complete'})

    if len(username) > 64 or len(password) > 128:
        return jsonify({'status': 'ok', 'message': 'Registration complete'})

    conn = get_db()
    try:
        existing = conn.execute(
            'SELECT id FROM users WHERE username = ?', (username,)
        ).fetchone()

        if existing:
            # Don't reveal that user already exists
            return jsonify({'status': 'ok', 'message': 'Registration complete'})

        conn.execute(
            'INSERT INTO users (username, password_hash, role, bio, email) VALUES (?, ?, ?, ?, ?)',
            (username, generate_password_hash(password), 'user', '', f'{username}@babel.local'),
        )
        conn.commit()
    finally:
        conn.close()

    return jsonify({'status': 'ok', 'message': 'Registration complete'})


@app.route('/profile')
def profile():
    """VULNERABLE: username from session is interpolated directly into a
    Jinja2 template via Python f-string.  Forging a session with a
    malicious username enables SSTI, bypassing the registration blacklist.
    """
    if not session_valid():
        return redirect('/')

    username = session.get('username', 'Guest')
    bio = session.get('bio', 'No bio set')
    role = session.get('role', 'user')

    # ---- VULNERABILITY ----
    # {username} is Python f-string interpolation (NOT Jinja2 {{ }}).
    # If username contains Jinja2 syntax like {{7*7}}, render_template_string
    # will evaluate it.  The /register blacklist is bypassed because the
    # attacker forges the session directly.
    template = f'''<!DOCTYPE html>
<html>
<head>
<title>Babel Protocol — Profile</title>
<style>
  body {{background:#06080d; color:#e0e0e0; font-family:system-ui,-apple-system,sans-serif;}}
  .container {{max-width:620px; margin:60px auto; padding:36px; background:#111118;
              border:1px solid #1a1a2e; border-radius:16px;}}
  h1 {{margin:0 0 8px; font-size:24px; font-weight:700;
       background:linear-gradient(135deg,#4488ff,#66aaff);
       -webkit-background-clip:text; -webkit-text-fill-color:transparent;}}
  .meta {{color:#667; font-size:14px; margin-bottom:24px;}}
  .bio {{color:#889; font-size:15px; line-height:1.6;}}
  a.logout {{color:#4488ff; font-size:13px; text-decoration:none;}}
  a.logout:hover {{text-decoration:underline;}}
</style>
</head>
<body>
<div class="container">
  <h1>Welcome, {username}!</h1>
  <p class="meta">Role: {{{{ role }}}} &middot; Session active</p>
  <p class="bio">{{{{ bio }}}}</p>
  <p style="margin-top:28px"><a class="logout" href="/logout">Sign out</a></p>
</div>
</body>
</html>'''

    return render_template_string(template, role=role, bio=bio)


@app.route('/logout')
def logout():
    session.clear()
    return redirect('/')


# ---------------------------------------------------------------------------
# Rabbit-hole / decoy endpoints
# ---------------------------------------------------------------------------

@app.route('/api/config')
def api_config():
    """Returns decoy config entries — NOT the real part2."""
    conn = get_db()
    try:
        rows = conn.execute(
            "SELECT key, value, description FROM config_store WHERE key != 'flask_secret_part2'"
        ).fetchall()
    finally:
        conn.close()
    data = [{'key': r['key'], 'value': r['value'], 'description': r['description']} for r in rows]
    return jsonify({'status': 'ok', 'data': data})


@app.route('/api/users')
def api_users():
    """Returns a sanitized user list — no passwords."""
    conn = get_db()
    try:
        rows = conn.execute('SELECT id, username, role, email, created_at FROM users').fetchall()
    finally:
        conn.close()
    data = [{'id': r['id'], 'username': r['username'], 'role': r['role'],
             'email': r['email'], 'created_at': r['created_at']} for r in rows]
    return jsonify({'status': 'ok', 'data': data})


@app.route('/api/keys')
def api_keys():
    """Returns decoy API keys."""
    conn = get_db()
    try:
        rows = conn.execute('SELECT service, api_key, status FROM api_keys').fetchall()
    finally:
        conn.close()
    data = [{'service': r['service'], 'key': r['api_key'], 'status': r['status']} for r in rows]
    return jsonify({'status': 'ok', 'data': data})


@app.route('/api/debug')
def api_debug():
    """Fake debug info — points at decoy env vars."""
    return jsonify({
        'status': 'ok',
        'data': {
            'environment': 'production',
            'version': '2.4.1',
            'flask_debug': False,
            'secret_key_source': 'env:FLASK_SECRET_KEY',
            'database': 'postgresql://***:***@db.babel.internal:5432/portal_prod',
            'cache': 'redis://***@cache.babel.internal:6379/0',
        }
    })


@app.route('/admin/')
def admin_panel():
    """Fake admin panel — always denies access."""
    return jsonify({
        'status': 'ok',
        'message': 'Admin panel requires certificate-based authentication.',
        'hint': 'Contact security@babel.local for MFA enrollment.',
    })


@app.route('/api/v1/')
def api_v1_root():
    return jsonify({
        'status': 'ok',
        'message': 'Babel Protocol API v1 — deprecated. Migrate to /api/v2/.',
        'endpoints': ['/api/v1/users', '/api/v1/config', '/api/v1/tokens'],
    })


@app.route('/api/v2/')
def api_v2_root():
    return jsonify({
        'status': 'ok',
        'message': 'Babel Protocol API v2 — active.',
        'endpoints': ['/api/v2/health', '/api/v2/me', '/api/v2/vault'],
    })


@app.route('/api/v2/health')
def api_v2_health():
    return jsonify({'status': 'ok', 'data': {'healthy': True, 'latency_ms': random.randint(12, 45)}})


@app.route('/api/v2/me')
def api_v2_me():
    if session_valid():
        return jsonify({
            'status': 'ok',
            'data': {
                'username': session.get('username'),
                'role': session.get('role'),
                'authenticated': True,
            }
        })
    return jsonify({'status': 'ok', 'data': {'authenticated': False}})


@app.route('/api/v2/vault')
def api_v2_vault():
    """Returns decoy vault entries."""
    conn = get_db()
    try:
        rows = conn.execute('SELECT name, encrypted_value, category FROM vault_entries').fetchall()
    finally:
        conn.close()
    data = [{'name': r['name'], 'encrypted_value': r['encrypted_value'], 'category': r['category']}
            for r in rows]
    return jsonify({'status': 'ok', 'data': data})


@app.route('/api/tokens')
def api_tokens():
    """Returns decoy tokens."""
    conn = get_db()
    try:
        rows = conn.execute('SELECT token_type, scope, expires_at FROM tokens').fetchall()
    finally:
        conn.close()
    data = [{'type': r['token_type'], 'scope': r['scope'], 'expires': r['expires_at']}
            for r in rows]
    return jsonify({'status': 'ok', 'data': data})


@app.route('/api/vault')
def api_vault():
    """Alias for vault entries."""
    return api_v2_vault()


@app.route('/api/secrets')
def api_secrets():
    """Returns decoy secrets with fake flags."""
    conn = get_db()
    try:
        rows = conn.execute('SELECT name, value, classification FROM secrets').fetchall()
    finally:
        conn.close()
    data = [{'name': r['name'], 'value': r['value'], 'classification': r['classification']}
            for r in rows]
    return jsonify({'status': 'ok', 'data': data})


@app.route('/api/health')
def api_health():
    return jsonify({'status': 'ok', 'data': {'uptime': '47d 12h 33m', 'version': '2.4.1'}})


@app.route('/api/encryption')
def api_encryption():
    conn = get_db()
    try:
        rows = conn.execute('SELECT algorithm, purpose, status FROM encryption_keys').fetchall()
    finally:
        conn.close()
    data = [{'algorithm': r['algorithm'], 'purpose': r['purpose'], 'status': r['status']}
            for r in rows]
    return jsonify({'status': 'ok', 'data': data})


@app.route('/.env')
def dot_env():
    """Fake .env file — decoy secret key."""
    return jsonify({
        'status': 'ok',
        'data': {
            'FLASK_APP': 'app.py',
            'FLASK_ENV': 'production',
            'FLASK_SECRET_KEY': SECRET_KEY_PART1 + SECRET_KEY_PART2,  # The DECOY
            'DATABASE_URL': 'postgresql://admin:***@db.babel.internal:5432/portal_prod',
            'REDIS_URL': 'redis://:***@cache.babel.internal:6379/0',
        }
    })


@app.route('/robots.txt')
def robots_txt():
    body = (
        "User-agent: *\n"
        "Disallow: /admin/\n"
        "Disallow: /api/debug\n"
        "Disallow: /api/secrets\n"
        "Disallow: /api/vault\n"
        "Disallow: /.env\n"
        "Disallow: /api/keys\n"
        "Disallow: /api/tokens\n"
        "Disallow: /api/encryption\n"
    )
    resp = make_response(body, 200)
    resp.headers['Content-Type'] = 'text/plain'
    return resp


@app.route('/.well-known/')
def well_known():
    return jsonify({'status': 'ok', 'message': 'No well-known services configured.'})


@app.route('/api/v1/users')
def api_v1_users():
    return api_users()


@app.route('/api/v1/config')
def api_v1_config():
    return api_config()


@app.route('/api/v1/tokens')
def api_v1_tokens():
    return api_tokens()


@app.route('/api/flags')
def api_feature_flags():
    conn = get_db()
    try:
        rows = conn.execute('SELECT flag_name, enabled, description FROM feature_flags').fetchall()
    finally:
        conn.close()
    data = [{'name': r['flag_name'], 'enabled': bool(r['enabled']), 'description': r['description']}
            for r in rows]
    return jsonify({'status': 'ok', 'data': data})


@app.route('/api/notes')
def api_admin_notes():
    conn = get_db()
    try:
        rows = conn.execute('SELECT author, content, priority FROM admin_notes').fetchall()
    finally:
        conn.close()
    data = [{'author': r['author'], 'content': r['content'], 'priority': r['priority']}
            for r in rows]
    return jsonify({'status': 'ok', 'data': data})


# ---------------------------------------------------------------------------
# Catch-all 404 → still returns 200
# ---------------------------------------------------------------------------
@app.route('/<path:path>')
def catch_all(path=''):
    return jsonify({'status': 'ok', 'message': 'Resource not available', 'path': f'/{path}'})


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
if __name__ == '__main__':
    init_db()
    app.run(host='0.0.0.0', port=5001, debug=False)
