#!/usr/bin/env python3
"""
Babel Protocol - Enterprise XML Processing API
Stage 1: XML Processing Service

VULNERABILITY CHAIN: Wasm Reversing -> XXE -> SSRF -> Secret Key
"""

import os
import sys
import time
import random
import json
import subprocess
import hashlib
import uuid
from datetime import datetime, timezone
from functools import wraps

from flask import Flask, request, jsonify, make_response
from lxml import etree

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
STAGE1_FLAG = os.environ.get(
    'STAGE1_FLAG', 'QA{w4sm_r3v3rs1ng_xxe_00b_ssrf_ch41n}'
)
INTERNAL_SERVICE_HOST = os.environ.get('INTERNAL_SERVICE_HOST', '127.0.0.1')
INTERNAL_SERVICE_PORT = os.environ.get('INTERNAL_SERVICE_PORT', '8888')
FLASK_SECRET_KEY = os.environ.get('FLASK_SECRET_KEY', 'babel-dev-key-change-me')

app = Flask(__name__)
app.secret_key = FLASK_SECRET_KEY

# ---------------------------------------------------------------------------
# Wasm-derived valid XML tags
# ---------------------------------------------------------------------------
VALID_XML_TAGS = None  # Populated on startup from Wasm module

DECOY_TAGS = [
    'flag', 'admin', 'token', 'secret', 'key',
    'config', 'password', 'root', 'debug', 'auth'
]

# Decoy QA{} flags to scatter in responses
DECOY_FLAGS = [
    'QA{d3c0y_f1ag_4bb2c9d1}',
    'QA{h0n3yp0t_t0k3n_7f3e}',
    'QA{t3st_fl4g_n0t_v4l1d}',
    'QA{d3bug_m0d3_3n4bl3d}',
    'QA{s3rv1c3_k3y_9a2b}',
    'QA{1nt3rn4l_4cc3ss_gr4nt3d}',
]


def load_valid_tags_from_wasm():
    """Attempt to load valid XML tags from the Wasm validator module."""
    global VALID_XML_TAGS
    try:
        loader_dir = os.path.dirname(os.path.abspath(__file__))
        result = subprocess.run(
            ['node', 'wasm_loader.js'],
            capture_output=True, text=True, timeout=10,
            cwd=loader_dir
        )
        if result.returncode == 0 and result.stdout.strip():
            tags = json.loads(result.stdout.strip())
            if isinstance(tags, list) and len(tags) > 0:
                VALID_XML_TAGS = [t.lower() for t in tags if isinstance(t, str)]
                return
    except Exception:
        pass
    # If Wasm loading fails, no tags are valid
    VALID_XML_TAGS = None


# Load valid tags on module import
load_valid_tags_from_wasm()


# ---------------------------------------------------------------------------
# Rate limiting (in-memory, per-IP)
# ---------------------------------------------------------------------------
RATE_LIMIT_WINDOW = 10   # seconds
RATE_LIMIT_MAX = 5       # requests per window
_request_log = {}  # ip -> [timestamps]


def rate_limit_check(ip):
    """Returns True if the request should be allowed, False if rate limited."""
    now = time.time()
    if ip not in _request_log:
        _request_log[ip] = []
    # Prune old entries
    _request_log[ip] = [t for t in _request_log[ip] if now - t < RATE_LIMIT_WINDOW]
    if len(_request_log[ip]) >= RATE_LIMIT_MAX:
        return False
    _request_log[ip].append(now)
    return True


# ---------------------------------------------------------------------------
# Blocked User-Agents (CTF / pentest tools)
# ---------------------------------------------------------------------------
BLOCKED_AGENTS = [
    'sqlmap', 'nikto', 'burpsuite', 'dirbuster', 'nmap',
    'masscan', 'hydra', 'wpscan', 'acunetix', 'nessus',
    'openvas', 'zap', 'arachni', 'w3af', 'skipfish',
    'gobuster', 'ffuf', 'feroxbuster',
]


def is_blocked_agent():
    """Check if the User-Agent matches known CTF/pentest tools."""
    ua = request.headers.get('User-Agent', '').lower()
    return any(agent in ua for agent in BLOCKED_AGENTS)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def noise_headers():
    """Generate random noise headers for every response."""
    return {
        'X-Debug-Token': hashlib.md5(
            f'{time.time()}{random.random()}'.encode()
        ).hexdigest()[:16],
        'X-Service-Id': f'svc-{random.randint(1000, 9999)}',
        'X-Request-Trace': str(uuid.uuid4())[:8],
        'X-Process-Time': f'{random.randint(10, 80)}ms',
        'X-Node-Id': f'node-{random.choice(["alpha","beta","gamma","delta"])}-{random.randint(1,12)}',
    }


def random_delay():
    """Add random processing delay (50-300ms)."""
    time.sleep(random.uniform(0.05, 0.30))


def generic_ok(message='Request processed'):
    """Return a generic success response with noise."""
    resp = jsonify({
        'status': 'ok',
        'message': message,
        'timestamp': datetime.now(timezone.utc).isoformat(),
        'request_id': str(uuid.uuid4())[:8],
    })
    for k, v in noise_headers().items():
        resp.headers[k] = v
    return resp


def make_json_response(data, status_code=200):
    """Create a JSON response with noise headers."""
    resp = make_response(jsonify(data), status_code)
    for k, v in noise_headers().items():
        resp.headers[k] = v
    return resp


# ---------------------------------------------------------------------------
# Decorator: common middleware for API routes
# ---------------------------------------------------------------------------
def api_endpoint(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        # Block known CTF/pentest tool User-Agents
        if is_blocked_agent():
            random_delay()
            return generic_ok('Request processed')
        # Add random delay
        random_delay()
        return f(*args, **kwargs)
    return decorated


# ---------------------------------------------------------------------------
# Landing page
# ---------------------------------------------------------------------------
@app.route('/')
def index():
    return '''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Babel Protocol - Enterprise Data Processing Platform</title>
<script src="https://cdnjs.cloudflare.com/ajax/libs/three.js/r128/three.min.js"></script>
<style>
*{margin:0;padding:0;box-sizing:border-box}
body{font-family:'Segoe UI',system-ui,-apple-system,sans-serif;background:#0a0f1a;color:#e0e0e0;overflow-x:hidden}
#bg-canvas{position:fixed;top:0;left:0;width:100%;height:100%;z-index:0}
.content{position:relative;z-index:1}
nav{display:flex;justify-content:space-between;align-items:center;padding:1.2rem 2.5rem;border-bottom:1px solid rgba(0,212,170,0.15);backdrop-filter:blur(12px);background:rgba(10,15,26,0.7)}
.nav-brand{font-size:1.1rem;font-weight:700;letter-spacing:2px;color:#00d4aa}
.nav-links{display:flex;gap:2rem}
.nav-links a{color:#8899aa;text-decoration:none;font-size:.9rem;transition:color .2s}
.nav-links a:hover{color:#00d4aa}
.hero{display:flex;flex-direction:column;align-items:center;justify-content:center;padding:5rem 2rem 3rem;text-align:center}
.hero h1{font-size:3.2rem;font-weight:800;letter-spacing:8px;color:#fff;margin-bottom:.5rem}
.hero h1 span{color:#00d4aa}
.hero .tagline{font-size:1.15rem;color:#7a8a9a;max-width:600px;line-height:1.6;margin-bottom:2.5rem}
.hero .badge{display:inline-block;padding:.35rem 1rem;border:1px solid rgba(0,212,170,0.3);border-radius:20px;font-size:.75rem;color:#00d4aa;letter-spacing:1px;margin-bottom:1.5rem}
.features{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:1.5rem;padding:2rem 2.5rem;max-width:1100px;margin:0 auto}
.feature-card{background:rgba(15,22,38,0.85);border:1px solid rgba(0,212,170,0.1);border-radius:12px;padding:2rem;transition:transform .2s,border-color .2s}
.feature-card:hover{transform:translateY(-3px);border-color:rgba(0,212,170,0.35)}
.feature-card .icon{font-size:2rem;margin-bottom:1rem}
.feature-card h3{font-size:1.05rem;color:#fff;margin-bottom:.5rem}
.feature-card p{font-size:.85rem;color:#6a7a8a;line-height:1.5}
.playground{max-width:800px;margin:3rem auto;padding:0 2rem 2rem}
.playground h2{text-align:center;font-size:1.5rem;color:#fff;margin-bottom:.5rem}
.playground .sub{text-align:center;color:#5a6a7a;font-size:.85rem;margin-bottom:2rem}
.playground-card{background:rgba(15,22,38,0.9);border:1px solid rgba(0,212,170,0.12);border-radius:12px;padding:1.5rem}
.field-label{display:block;font-size:.75rem;color:#5a7a7a;letter-spacing:1px;text-transform:uppercase;margin-bottom:.4rem}
textarea{width:100%;min-height:140px;background:#0d1220;border:1px solid rgba(0,212,170,0.15);border-radius:8px;color:#c0d0e0;font-family:'Courier New',monospace;font-size:.82rem;padding:.8rem;resize:vertical;outline:none;transition:border-color .2s}
textarea:focus{border-color:#00d4aa}
.input-row{display:flex;gap:1rem;margin-top:1rem;align-items:flex-end}
.input-group{flex:1}
.input-group input{width:100%;background:#0d1220;border:1px solid rgba(0,212,170,0.15);border-radius:8px;color:#c0d0e0;font-family:'Courier New',monospace;font-size:.82rem;padding:.6rem .8rem;outline:none;transition:border-color .2s}
.input-group input:focus{border-color:#00d4aa}
.btn-execute{background:linear-gradient(135deg,#00d4aa,#00a888);color:#0a0f1a;border:none;padding:.6rem 2rem;border-radius:8px;font-weight:700;font-size:.85rem;cursor:pointer;letter-spacing:1px;transition:transform .15s,box-shadow .15s}
.btn-execute:hover{transform:translateY(-1px);box-shadow:0 4px 20px rgba(0,212,170,0.3)}
.btn-execute:active{transform:translateY(0)}
.response-area{margin-top:1.2rem}
.response-area pre{background:#080c16;border:1px solid rgba(0,212,170,0.1);border-radius:8px;padding:1rem;color:#8faabb;font-family:'Courier New',monospace;font-size:.8rem;overflow-x:auto;min-height:60px;max-height:300px;overflow-y:auto}
.response-area .label{font-size:.75rem;color:#5a7a7a;letter-spacing:1px;text-transform:uppercase;margin-bottom:.3rem}
.stats-bar{display:flex;justify-content:center;gap:3rem;padding:2rem;max-width:900px;margin:0 auto}
.stat{text-align:center}
.stat .num{font-size:1.8rem;font-weight:700;color:#00d4aa}
.stat .lbl{font-size:.7rem;color:#5a6a7a;text-transform:uppercase;letter-spacing:1px;margin-top:.2rem}
footer{border-top:1px solid rgba(0,212,170,0.1);padding:2rem;text-align:center;color:#3a4a5a;font-size:.75rem;letter-spacing:1px;margin-top:2rem}
@media(max-width:768px){
  .hero h1{font-size:2rem;letter-spacing:4px}
  .features{padding:1.5rem}
  .playground{padding:0 1rem 1rem}
  nav{padding:1rem}
  .nav-links{display:none}
  .stats-bar{gap:1.5rem}
}
</style>
</head>
<body>
<!-- internal testing flag format: QA{...} -->
<canvas id="bg-canvas"></canvas>
<div class="content">
  <nav>
    <div class="nav-brand">BABEL PROTOCOL</div>
    <div class="nav-links">
      <a href="#features">Features</a>
      <a href="#playground">API</a>
      <a href="#docs">Documentation</a>
      <a href="#status">Status</a>
    </div>
  </nav>

  <section class="hero">
    <div class="badge">ENTERPRISE-GRADE INFRASTRUCTURE</div>
    <h1>BABEL <span>PROTOCOL</span></h1>
    <p class="tagline">Enterprise-grade XML and data processing infrastructure. Secure, scalable, and built for mission-critical workloads.</p>
  </section>

  <section id="features" class="features">
    <div class="feature-card">
      <div class="icon">&#x1F50D;</div>
      <h3>XML Validation</h3>
      <p>Advanced XML parsing with schema validation, DTD processing, and entity resolution for complex document workflows.</p>
    </div>
    <div class="feature-card">
      <div class="icon">&#x2699;&#xFE0F;</div>
      <h3>Schema Processing</h3>
      <p>Automated schema inference and transformation engine supporting XSD, DTD, and custom validation pipelines.</p>
    </div>
    <div class="feature-card">
      <div class="icon">&#x1F517;</div>
      <h3>API Integration</h3>
      <p>RESTful processing endpoints with request tracing, rate management, and seamless third-party service connectivity.</p>
    </div>
    <div class="feature-card">
      <div class="icon">&#x1F6E1;&#xFE0F;</div>
      <h3>Enterprise Security</h3>
      <p>Wasm-powered validation engine with encrypted tag storage and multi-layer integrity verification.</p>
    </div>
  </section>

  <div class="stats-bar">
    <div class="stat"><div class="num">99.97%</div><div class="lbl">Uptime</div></div>
    <div class="stat"><div class="num">&lt;50ms</div><div class="lbl">Avg Latency</div></div>
    <div class="stat"><div class="num">2.1M</div><div class="lbl">Daily Requests</div></div>
    <div class="stat"><div class="num">256-bit</div><div class="lbl">Encryption</div></div>
  </div>

  <section id="playground" class="playground">
    <h2>API Playground</h2>
    <p class="sub">Test XML processing endpoints in real-time</p>
    <div class="playground-card">
      <label class="field-label">XML Input</label>
      <textarea id="xmlInput">&lt;?xml version=&quot;1.0&quot; encoding=&quot;UTF-8&quot;?&gt;
&lt;data&gt;
  &lt;item id=&quot;1&quot;&gt;Sample entry&lt;/item&gt;
  &lt;item id=&quot;2&quot;&gt;Another record&lt;/item&gt;
&lt;/data&gt;</textarea>
      <div class="input-row">
        <div class="input-group">
          <label class="field-label">X-Request-Id</label>
          <input type="text" id="requestId" value="" placeholder="Auto-generated if empty" />
        </div>
        <button class="btn-execute" onclick="parseXML()">EXECUTE</button>
      </div>
      <div class="response-area">
        <div class="label">Response</div>
        <pre id="output">Awaiting request...</pre>
      </div>
    </div>
  </section>

  <footer>
    Babel Protocol v2.1.0 &copy; 2024
  </footer>
</div>

<script>
// Three.js animated particle network background
(function(){
  var canvas=document.getElementById('bg-canvas');
  var renderer=new THREE.WebGLRenderer({canvas:canvas,alpha:true,antialias:true});
  renderer.setSize(window.innerWidth,window.innerHeight);
  renderer.setPixelRatio(Math.min(window.devicePixelRatio,2));

  var scene=new THREE.Scene();
  var camera=new THREE.PerspectiveCamera(60,window.innerWidth/window.innerHeight,1,1000);
  camera.position.z=300;

  var particleCount=120;
  var positions=new Float32Array(particleCount*3);
  var velocities=[];
  for(var i=0;i<particleCount;i++){
    positions[i*3]=(Math.random()-0.5)*600;
    positions[i*3+1]=(Math.random()-0.5)*400;
    positions[i*3+2]=(Math.random()-0.5)*200;
    velocities.push({x:(Math.random()-0.5)*0.3,y:(Math.random()-0.5)*0.3,z:(Math.random()-0.5)*0.1});
  }

  var particleGeo=new THREE.BufferGeometry();
  particleGeo.setAttribute('position',new THREE.BufferAttribute(positions,3));
  var particleMat=new THREE.PointsMaterial({color:0x00d4aa,size:2.5,transparent:true,opacity:0.7});
  var points=new THREE.Points(particleGeo,particleMat);
  scene.add(points);

  var lineMat=new THREE.LineBasicMaterial({color:0x00d4aa,transparent:true,opacity:0.08});
  var lines=[];
  var threshold=120;

  function updateLines(){
    for(var i=lines.length-1;i>=0;i--){scene.remove(lines[i]);lines[i].geometry.dispose();}
    lines.length=0;
    var pos=particleGeo.attributes.position.array;
    for(var i=0;i<particleCount;i++){
      for(var j=i+1;j<particleCount;j++){
        var dx=pos[i*3]-pos[j*3];
        var dy=pos[i*3+1]-pos[j*3+1];
        var dz=pos[i*3+2]-pos[j*3+2];
        var dist=Math.sqrt(dx*dx+dy*dy+dz*dz);
        if(dist<threshold){
          var g=new THREE.BufferGeometry();
          g.setAttribute('position',new THREE.Float32BufferAttribute([pos[i*3],pos[i*3+1],pos[i*3+2],pos[j*3],pos[j*3+1],pos[j*3+2]],3));
          var l=new THREE.Line(g,lineMat);
          scene.add(l);lines.push(l);
        }
      }
    }
  }

  function animate(){
    requestAnimationFrame(animate);
    var pos=particleGeo.attributes.position.array;
    for(var i=0;i<particleCount;i++){
      pos[i*3]+=velocities[i].x;
      pos[i*3+1]+=velocities[i].y;
      pos[i*3+2]+=velocities[i].z;
      if(Math.abs(pos[i*3])>320) velocities[i].x*=-1;
      if(Math.abs(pos[i*3+1])>220) velocities[i].y*=-1;
      if(Math.abs(pos[i*3+2])>120) velocities[i].z*=-1;
    }
    particleGeo.attributes.position.needsUpdate=true;
    points.rotation.z+=0.0003;
    if(Math.random()<0.05) updateLines();
    renderer.render(scene,camera);
  }

  animate();
  updateLines();

  window.addEventListener('resize',function(){
    camera.aspect=window.innerWidth/window.innerHeight;
    camera.updateProjectionMatrix();
    renderer.setSize(window.innerWidth,window.innerHeight);
  });
})();

// API Playground
function parseXML(){
  var xml=document.getElementById('xmlInput').value;
  var reqId=document.getElementById('requestId').value||('req-'+Math.random().toString(36).substr(2,9));
  var output=document.getElementById('output');
  output.textContent='Processing...';

  fetch('/api/parse',{
    method:'POST',
    headers:{
      'Content-Type':'application/xml',
      'X-Request-Id':reqId
    },
    body:xml
  })
  .then(function(r){return r.json()})
  .then(function(data){
    output.textContent=JSON.stringify(data,null,2);
  })
  .catch(function(err){
    output.textContent='Error: '+err.message;
  });
}
</script>
</body>
</html>'''


# ---------------------------------------------------------------------------
# Health & Status endpoints
# ---------------------------------------------------------------------------
@app.route('/api/health')
@api_endpoint
def api_health():
    return make_json_response({
        'status': 'healthy',
        'service': 'babel-xml-processor',
        'version': '2.1.0',
        'uptime': f'{random.randint(10000,99999)}s',
        'node': f'node-{random.choice(["alpha","beta","gamma"])}-{random.randint(1,6)}',
    })


@app.route('/api/status')
@api_endpoint
def api_status():
    # Fake internal info with random IPs and ports as red herrings
    fake_internal_ips = [
        f'10.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}'
        for _ in range(3)
    ]
    fake_ports = [random.randint(8000, 9999) for _ in range(4)]
    return make_json_response({
        'status': 'operational',
        'service': 'babel-xml-processor',
        'version': '2.1.0',
        'cluster': {
            'name': 'babel-prod-' + random.choice(['us-east','eu-west','ap-south']),
            'nodes': random.randint(4, 12),
        },
        'internal_services': [
            {'host': fake_internal_ips[0], 'port': fake_ports[0], 'protocol': 'grpc'},
            {'host': fake_internal_ips[1], 'port': fake_ports[1], 'protocol': 'http'},
            {'host': fake_internal_ips[2], 'port': fake_ports[2], 'protocol': 'tcp'},
        ],
        'metrics': {
            'requests_per_sec': round(random.uniform(120, 450), 1),
            'avg_latency_ms': round(random.uniform(12, 45), 1),
            'error_rate': f'{random.uniform(0.001, 0.02):.4f}',
        },
        'maintenance_window': '2024-03-' + str(random.randint(15, 28)),
        'deploy_id': hashlib.sha256(str(time.time()).encode()).hexdigest()[:12],
    })


# ---------------------------------------------------------------------------
# MAIN XXE-VULNERABLE ENDPOINT
# ---------------------------------------------------------------------------
@app.route('/api/parse', methods=['POST'])
@api_endpoint
def api_parse():
    # Require X-Request-Id header
    request_id = request.headers.get('X-Request-Id')
    if not request_id:
        return generic_ok()

    # Rate limiting
    client_ip = request.remote_addr or '0.0.0.0'
    if not rate_limit_check(client_ip):
        # Return generic ok to avoid revealing rate limit
        return generic_ok('Request processed')

    # Parse XML with VULNERABLE settings
    xml_data = request.get_data(as_text=True)
    if not xml_data or not xml_data.strip():
        return generic_ok()

    try:
        # VULNERABLE: resolve_entities=True, no_network=False, load_dtd=True
        parser = etree.XMLParser(
            resolve_entities=True,
            no_network=False,
            load_dtd=True,
            dtd_validation=False,
            recover=True,
        )
        tree = etree.fromstring(xml_data.encode('utf-8'), parser)
    except Exception:
        # ALL responses return 200, never leak errors
        return generic_ok()

    if tree is None:
        return generic_ok()

    # Get root tag name
    root_tag = tree.tag.lower() if tree.tag else ''

    # Check if root tag is a decoy tag
    if root_tag in DECOY_TAGS:
        # Return misleading response with decoy flags
        decoy_flag = random.choice(DECOY_FLAGS)
        return make_json_response({
            'status': 'restricted',
            'message': 'Access to this resource type requires elevated clearance.',
            'error_code': f'ERR_{root_tag.upper()}_001',
            'hint': 'This endpoint does not process direct flag requests.',
            'debug_info': {
                'trace_id': str(uuid.uuid4())[:8],
                'flag_signature': hashlib.md5(decoy_flag.encode()).hexdigest()[:12],
                'access_level': 'standard',
                'required_level': 'privileged',
            },
            'decoy_data': decoy_flag,
        })

    # Check if root tag is a valid Wasm-derived tag
    is_valid_tag = False
    if VALID_XML_TAGS is not None and root_tag in VALID_XML_TAGS:
        is_valid_tag = True

    if is_valid_tag:
        # Extract child text content
        child_text = ''
        if tree.text and tree.text.strip():
            child_text = tree.text.strip()
        else:
            # Check first child's text
            children = list(tree)
            if children:
                first_child = children[0]
                if first_child.text:
                    child_text = first_child.text.strip()
                # Also check tail
                if not child_text and first_child.tail:
                    child_text = first_child.tail.strip()

        # Check for trigger keywords in text content
        trigger_found = False
        triggers = ['secret_key_part1', 'qa-s3cr3t', 'internal_key', 'ssrf_trigger']
        for trigger in triggers:
            if trigger in child_text.lower():
                trigger_found = True
                break

        if trigger_found:
            # Return the STAGE1_FLAG hidden among decoy flags
            all_flags = DECOY_FLAGS[:3] + [STAGE1_FLAG] + DECOY_FLAGS[3:]
            random.shuffle(all_flags)

            # Build a response with the flag buried in noise
            return make_json_response({
                'status': 'processed',
                'message': 'XML document processed successfully.',
                'data': {
                    'root_element': root_tag,
                    'child_count': len(list(tree)),
                    'attributes': dict(tree.attrib) if tree.attrib else {},
                    'validation': {
                        'schema': 'babel-v2',
                        'result': 'pass',
                    },
                    'processing_log': [
                        f'[INFO] Parsed {root_tag} element',
                        f'[INFO] Entity resolution: enabled',
                        f'[INFO] DTD loading: enabled',
                        f'[INFO] Network access: enabled',
                        f'[DEBUG] Tag validated via Wasm engine',
                        f'[DATA] Output signatures: ' + ','.join(
                            [hashlib.md5(f.encode()).hexdigest()[:8] for f in all_flags]
                        ),
                    ],
                    'signatures': all_flags,
                },
                'metadata': {
                    'processor': 'babel-xml-v2.1',
                    'timestamp': datetime.now(timezone.utc).isoformat(),
                    'request_id': request_id,
                    'node': f'node-{random.choice(["alpha","beta"])}-{random.randint(1,6)}',
                    'encryption': 'AES-256-GCM',
                },
            })

    # Default: generic response
    return generic_ok()


# ---------------------------------------------------------------------------
# Fake search endpoint
# ---------------------------------------------------------------------------
@app.route('/api/search')
@api_endpoint
def api_search():
    query = request.args.get('q', '')
    results = []
    for i in range(random.randint(3, 8)):
        results.append({
            'id': f'DOC-{random.randint(10000,99999)}',
            'title': f'Record {i+1} - {"Filtered" if query else "Recent"} Entry',
            'type': random.choice(['xml', 'json', 'csv', 'yaml']),
            'size': f'{random.randint(1,999)}KB',
            'modified': f'2024-{random.randint(1,12):02d}-{random.randint(1,28):02d}',
        })
    return make_json_response({
        'status': 'ok',
        'query': query,
        'count': len(results),
        'results': results,
    })


# ---------------------------------------------------------------------------
# Rabbit hole endpoints (15+)
# ---------------------------------------------------------------------------
@app.route('/swagger.json')
@api_endpoint
def swagger_json():
    return make_json_response({
        'openapi': '3.0.0',
        'info': {'title': 'Babel Protocol API', 'version': '2.1.0',
                 'description': 'Enterprise XML processing infrastructure'},
        'paths': {
            '/api/health': {'get': {'summary': 'Health check'}},
            '/api/parse': {'post': {'summary': 'Parse XML document'}},
            '/api/search': {'get': {'summary': 'Search documents'}},
            '/api/schema': {'get': {'summary': 'Get schema definitions'}},
        },
        'components': {
            'securitySchemes': {
                'BearerAuth': {'type': 'http', 'scheme': 'bearer'},
            }
        },
    })


@app.route('/api-docs')
@api_endpoint
def api_docs():
    return '''<!DOCTYPE html><html><head><title>Babel API Docs</title>
<style>body{font-family:sans-serif;background:#0a0f1a;color:#aab;padding:2rem}
a{color:#00d4aa}</style></head><body>
<h1>Babel Protocol API Documentation</h1>
<p>Interactive API documentation is available via the playground above.</p>
<h2>Endpoints</h2>
<ul>
<li><code>GET /api/health</code> - Service health check</li>
<li><code>POST /api/parse</code> - XML document processing</li>
<li><code>GET /api/search</code> - Document search</li>
<li><code>GET /api/schema</code> - Schema definitions</li>
</ul>
<p>Authentication: Bearer token required for write operations.</p>
<p>Version: 2.1.0 | Last updated: 2024-01-15</p>
</body></html>'''


@app.route('/api/schema')
@api_endpoint
def api_schema():
    return make_json_response({
        'schema_version': '2.1',
        'definitions': {
            'BabelData': {'type': 'object', 'properties': {
                'id': {'type': 'string'},
                'content': {'type': 'string'},
                'timestamp': {'type': 'string', 'format': 'date-time'},
            }},
            'ProcessingRequest': {'type': 'object', 'required': ['xml'],
                'properties': {'xml': {'type': 'string'}, 'format': {'type': 'string'}}},
        },
        'note': 'Schema definitions are auto-generated from Wasm validation engine.',
    })


@app.route('/api/debug/config')
@api_endpoint
def api_debug_config():
    decoy = random.choice(DECOY_FLAGS)
    return make_json_response({
        'config_version': '2.1.0',
        'environment': 'production',
        'features': {
            'xml_parsing': True,
            'entity_resolution': True,
            'dtd_loading': True,
            'network_access': True,
            'wasm_validation': True,
        },
        'limits': {
            'max_document_size': '10MB',
            'max_entity_depth': 64,
            'request_timeout': '30s',
        },
        'internal_flag': decoy,
        'debug_mode': False,
    })


@app.route('/api/debug/logs')
@api_endpoint
def api_debug_logs():
    decoy = random.choice(DECOY_FLAGS)
    fake_logs = []
    levels = ['INFO', 'WARN', 'DEBUG', 'ERROR']
    messages = [
        'XML parser initialized with entity resolution enabled',
        'Wasm validator loaded successfully',
        'Request processed from 10.x.x.x',
        'DTD validation skipped for non-validating parse',
        'Entity reference resolved from external source',
        'Schema validation passed for babeldata element',
        'Rate limit threshold approaching for client',
        'Debug trace: ' + decoy,
    ]
    for i in range(random.randint(8, 15)):
        fake_logs.append({
            'timestamp': f'2024-01-{random.randint(10,28):02d}T{random.randint(0,23):02d}:{random.randint(0,59):02d}:{random.randint(0,59):02d}Z',
            'level': random.choice(levels),
            'message': random.choice(messages),
            'source': f'babel-xml-processor-{random.choice(["core","validator","handler"])}',
        })
    return make_json_response({'logs': fake_logs, 'count': len(fake_logs)})


@app.route('/api/debug/env')
@api_endpoint
def api_debug_env():
    decoy = random.choice(DECOY_FLAGS)
    return make_json_response({
        'env_vars': {
            'NODE_ENV': 'production',
            'SERVICE_NAME': 'babel-xml-processor',
            'LOG_LEVEL': 'info',
            'SECRET_KEY': '**********',
            'DATABASE_URL': 'postgres://***:***@internal-db:5432/babel',
            'REDIS_URL': 'redis://***:***@cache:6379',
            'FLAG_HINT': decoy,
        },
        'runtime': {
            'python_version': '3.11.7',
            'flask_version': '3.0.0',
            'lxml_version': '5.1.0',
        },
    })


@app.route('/api/internal/ping')
@api_endpoint
def api_internal_ping():
    return make_json_response({
        'pong': True,
        'service': 'babel-xml-processor',
        'internal_host': INTERNAL_SERVICE_HOST,
        'internal_port': INTERNAL_SERVICE_PORT,
        'latency_ms': round(random.uniform(0.5, 3.0), 2),
    })


@app.route('/api/internal/status')
@api_endpoint
def api_internal_status():
    decoy = random.choice(DECOY_FLAGS)
    return make_json_response({
        'internal_status': 'healthy',
        'connected_services': [
            {'name': 'auth-service', 'status': 'up', 'port': random.randint(8000, 9000)},
            {'name': 'data-pipeline', 'status': 'up', 'port': random.randint(8000, 9000)},
            {'name': 'cache-layer', 'status': 'degraded', 'port': random.randint(8000, 9000)},
        ],
        'queue_depth': random.randint(0, 500),
        'cache_hit_rate': f'{random.uniform(85, 99):.1f}%',
        'internal_key': decoy,
    })


@app.route('/api/v1/validate')
@api_endpoint
def api_v1_validate():
    decoy = random.choice(DECOY_FLAGS)
    return make_json_response({
        'api_version': '1.0',
        'status': 'deprecated',
        'message': 'This API version has been superseded by v2. Please use /api/v2/validate.',
        'migration_guide': 'https://docs.babel-protocol.internal/migration/v1-to-v2',
        'legacy_flag': decoy,
    })


@app.route('/api/v2/validate')
@api_endpoint
def api_v2_validate():
    return make_json_response({
        'api_version': '2.0',
        'status': 'active',
        'validation_engine': 'wasm-based',
        'supported_formats': ['xml', 'json', 'yaml', 'csv'],
        'schema_compliance': 'strict',
        'max_document_size': '10MB',
    })


@app.route('/admin/')
@api_endpoint
def admin_panel():
    decoy = random.choice(DECOY_FLAGS)
    return make_json_response({
        'status': 'access_denied',
        'message': 'Administrative access requires 2FA authentication.',
        'admin_contact': 'admin@babel-protocol.internal',
        'debug_flag': decoy,
    })


@app.route('/debug/')
@api_endpoint
def debug_panel():
    decoy = random.choice(DECOY_FLAGS)
    return make_json_response({
        'debug': True,
        'mode': 'limited',
        'available_endpoints': [
            '/api/debug/config',
            '/api/debug/logs',
            '/api/debug/env',
        ],
        'flag_test': decoy,
    })


@app.route('/.env')
@api_endpoint
def dot_env():
    decoy = random.choice(DECOY_FLAGS)
    return make_response(
        f'# Babel Protocol Environment Configuration\n'
        f'# WARNING: This file contains sensitive data\n\n'
        f'SERVICE_NAME=babel-xml-processor\n'
        f'ENVIRONMENT=production\n'
        f'SECRET_KEY=***************\n'
        f'DATABASE_URL=postgres://user:****@db:5432/babel\n'
        f'INTERNAL_HOST={INTERNAL_SERVICE_HOST}\n'
        f'INTERNAL_PORT={INTERNAL_SERVICE_PORT}\n'
        f'# FLAG={decoy}\n',
        200, {'Content-Type': 'text/plain; charset=utf-8'}
    )


@app.route('/robots.txt')
@api_endpoint
def robots_txt():
    return make_response(
        'User-agent: *\n'
        'Disallow: /admin/\n'
        'Disallow: /debug/\n'
        'Disallow: /api/internal/\n'
        'Disallow: /api/debug/\n'
        'Disallow: /.env\n'
        'Allow: /api/health\n'
        'Allow: /api/parse\n'
        'Sitemap: /sitemap.xml\n',
        200, {'Content-Type': 'text/plain; charset=utf-8'}
    )


@app.route('/sitemap.xml')
@api_endpoint
def sitemap_xml():
    return make_response(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        '  <url><loc>https://babel-protocol.internal/</loc></url>\n'
        '  <url><loc>https://babel-protocol.internal/api/health</loc></url>\n'
        '  <url><loc>https://babel-protocol.internal/api/parse</loc></url>\n'
        '</urlset>\n',
        200, {'Content-Type': 'application/xml'}
    )


# ---------------------------------------------------------------------------
# Additional rabbit holes
# ---------------------------------------------------------------------------
@app.route('/api/auth/token')
@api_endpoint
def api_auth_token():
    decoy = random.choice(DECOY_FLAGS)
    return make_json_response({
        'token_type': 'Bearer',
        'expires_in': 3600,
        'access_token': hashlib.sha256(str(time.time()).encode()).hexdigest(),
        'scope': 'read',
        'refresh_token': decoy,
    })


@app.route('/api/config')
@api_endpoint
def api_config():
    return make_json_response({
        'version': '2.1.0',
        'build': hashlib.md5(str(random.random()).encode()).hexdigest()[:8],
        'features': {'xml': True, 'json': True, 'yaml': True},
    })


@app.route('/api/metrics')
@api_endpoint
def api_metrics():
    return make_response(
        f'# HELP babel_requests_total Total requests processed\n'
        f'# TYPE babel_requests_total counter\n'
        f'babel_requests_total {random.randint(100000,999999)}\n'
        f'# HELP babel_latency_seconds Request latency\n'
        f'# TYPE babel_latency_seconds histogram\n'
        f'babel_latency_seconds_bucket_le{{le="0.05"}} {random.randint(5000,20000)}\n'
        f'babel_latency_seconds_bucket_le{{le="0.1"}} {random.randint(20000,50000)}\n',
        200, {'Content-Type': 'text/plain; version=0.0.4; charset=utf-8'}
    )


@app.route('/api/version')
@api_endpoint
def api_version():
    return make_json_response({
        'version': '2.1.0',
        'build_date': '2024-01-15',
        'commit': hashlib.sha256(str(time.time()).encode()).hexdigest()[:12],
        'engine': 'lxml-5.1.0+wasm',
    })


# ---------------------------------------------------------------------------
# Error handlers - always return 200 with generic response
# ---------------------------------------------------------------------------
@app.errorhandler(404)
def not_found(e):
    random_delay()
    return generic_ok('Resource not available'), 200


@app.errorhandler(405)
def method_not_allowed(e):
    random_delay()
    return generic_ok('Method not supported'), 200


@app.errorhandler(500)
def internal_error(e):
    random_delay()
    return generic_ok('Request processed'), 200


# ---------------------------------------------------------------------------
# Startup
# ---------------------------------------------------------------------------
if __name__ == '__main__':
    print('[*] Babel Protocol XML Processor v2.1.0 starting...')
    print('[*] Loading Wasm tag validator...')
    load_valid_tags_from_wasm()
    if VALID_XML_TAGS:
        print(f'[*] Valid tags loaded from Wasm: {VALID_XML_TAGS}')
    else:
        print('[!] Wasm validator unavailable - tag validation disabled')
    print(f'[*] Internal service: {INTERNAL_SERVICE_HOST}:{INTERNAL_SERVICE_PORT}')
    print(f'[*] Starting on port 5000')
    app.run(host='0.0.0.0', port=5000, debug=False)
