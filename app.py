import sys
from pathlib import Path
from typing import Dict, List, Any, Optional

from fastapi import FastAPI, Body, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
import re
from datetime import datetime

# --- Import path setup so Phase 1/2/3 modules can be imported when running this file directly ---
CURRENT_FILE = Path(__file__).resolve()
PROJECT_ROOT = CURRENT_FILE.parent
for folder in ["Phase 1", "Phase 2", "Phase 3"]:
    path = str(PROJECT_ROOT / folder)
    if path not in sys.path:
        sys.path.append(path)

# Phase 1 + Phase 2 pipeline utilities
from ml_engine import _fit_model, _prepare_training_data, _prepare_detection_data  # type: ignore
from decision_engine import decide  # type: ignore

# Phase 3 components
from rule_store import RuleStore  # type: ignore
from waf_simulator import WAFSimulator  # type: ignore


app = FastAPI(title="Hackathon WAF Demo API")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Global, in-memory state for Phase 3
RULE_STORE = RuleStore()
WAF = WAFSimulator(RULE_STORE)

# In-memory latest SQLi alert (admin-visible only)
LAST_SQLI_ALERT: Optional[Dict[str, Any]] = None


@app.get("/health")
def health() -> Dict[str, str]:
    return {"status": "ok"}


@app.get("/run-demo")
def run_demo_endpoint(
    train_duration: int = 5,
    detect_mode: str = "attack",
    detect_duration: int = 2,
    window: int = 10,
) -> Dict[str, Any]:
    # 1) Train on normal
    train_vectors: List[List[float]] = _prepare_training_data(train_duration, window)
    model, scaler = _fit_model(train_vectors)
    if model is None or scaler is None:
        return {
            "error": "Model training failed (not enough data)",
            "rules": RULE_STORE.get_rules()
        }

    if model is None or scaler is None:
        return {"error": "Training failed (no data). Try increasing train_duration.", "rules": RULE_STORE.get_rules()}

    # 2) Detect features by IP
    feats_by_ip: Dict[str, List[float]] = _prepare_detection_data(detect_mode, detect_duration, window)
    if not feats_by_ip:
        return {"error": "No detection data", "rules": RULE_STORE.get_rules()}

    # Choose an IP (prefer anomalous)
    chosen_ip: Optional[str] = None
    chosen_features: Optional[List[float]] = None
    for ip, vec in feats_by_ip.items():
        pred = model.predict(scaler.transform([vec]))[0]
        if pred == -1:
            chosen_ip = ip
            chosen_features = vec
            break
    if chosen_ip is None:
        chosen_ip, chosen_features = next(iter(feats_by_ip.items()))

    # Safety check
    assert chosen_ip is not None and chosen_features is not None

    # 3) Decision engine
    pred = model.predict(scaler.transform([chosen_features]))[0]
    anomalous = bool(pred == -1) or chosen_features[0] > 150
    decision = decide(chosen_features, anomalous)

    # 4) WAF simulation with current rules
    waf_result = WAF.check_request(chosen_ip, chosen_features)

    return {
        "ip": chosen_ip,
        "features": [float(x) for x in chosen_features],
        "anomalous": anomalous,
        "decision": decision,
        "waf_result": waf_result,
        "rules": RULE_STORE.get_rules(),
    }


@app.get("/rules")
def list_rules() -> Dict[str, Any]:
    return {"rules": RULE_STORE.get_rules()}


@app.post("/approve-rule")
def approve_rule(rule: Dict[str, Any] = Body(...)) -> Dict[str, Any]:
    # Expecting the structured rule object (type, rule, severity)
    RULE_STORE.add_rule(rule)
    return {"status": "approved", "rule": rule, "rules": RULE_STORE.get_rules()}


@app.post("/clear-rules")
def clear_rules() -> Dict[str, Any]:
    RULE_STORE.clear()
    return {"status": "cleared", "rules": RULE_STORE.get_rules()}


# ---------------- Public Website (Phase: User Website) ----------------
USER_SITE_DIR = PROJECT_ROOT / "User Website"
ADMIN_SITE_DIR = PROJECT_ROOT / "Admin Website"


def _read_user_page(name: str) -> Optional[str]:
    fp = USER_SITE_DIR / name
    if fp.exists():
        try:
            return fp.read_text(encoding="utf-8")
        except Exception:
            return None
    return None


def _read_admin_page(name: str) -> Optional[str]:
    fp = ADMIN_SITE_DIR / name
    if fp.exists():
        try:
            return fp.read_text(encoding="utf-8")
        except Exception:
            return None
    return None


@app.get("/login", response_class=HTMLResponse)
def public_login() -> HTMLResponse:
    html = _read_user_page("login.html")
    if not html:
        html = "<h2>Login</h2><p>Demo page missing. Create User Website/login.html</p>"
    return HTMLResponse(content=html)


@app.get("/home", response_class=HTMLResponse)
def public_home() -> HTMLResponse:
    html = _read_user_page("home.html")
    if not html:
        html = "<h2>Home</h2><p>Welcome to the demo site.</p>"
    return HTMLResponse(content=html)

def _client_ip(request: Request) -> str:
    xff = request.headers.get("x-forwarded-for")
    if xff:
        return xff.split(",")[0].strip()
    return request.client.host if request.client else "127.0.0.1"

ADMIN_SITE_DIR = PROJECT_ROOT / "Admin Website"

@app.get("/admin", response_class=HTMLResponse)
def admin_dashboard():
    fp = ADMIN_SITE_DIR / "dashboard.html"
    if fp.exists():
        return HTMLResponse(fp.read_text(encoding="utf-8"))
    return HTMLResponse("<h2>Admin dashboard not found</h2>")

@app.get("/api/data")
async def api_data(request: Request,
                   count: float = 5,
                   unique_paths: float = 2,
                   avg_payload: float = 400,
                   avg_gap: float = 1.0) -> JSONResponse:
    """
    Public API endpoint (demo).
    - Users do not see ML internals.
    - We simulate WAF enforcement using current rules.
    - Features can be provided via query params for demo testing.
      Example to trigger block: /api/data?count=150&unique_paths=6&avg_payload=1400&avg_gap=0.05
    """
    ip = _client_ip(request)
    features = [count, unique_paths, avg_payload, avg_gap]
    waf_result = WAF.check_request(ip, features)

    if waf_result.get("status") == "BLOCKED":
        return JSONResponse(status_code=403, content={
            "status": 403,
            "error": "Access denied",
            "reason": waf_result.get("reason"),
        })

    return JSONResponse(content={
        "status": 200,
        "message": "OK",
        "data": {"hello": "world"},
    })


# ---------------- Admin Dashboard ----------------
@app.get("/admin", response_class=HTMLResponse)
def admin_dashboard() -> HTMLResponse:
    html = _read_admin_page("dashboard.html")
    if not html:
        html = (
            "<h2>Admin Dashboard</h2>"
            "<p>dashboard.html not found. Create Admin Website/dashboard.html</p>"
        )
    return HTMLResponse(content=html)


# ---------------- SQL Injection Detection (Login) ----------------
_SQLI_PATTERNS = [
    r"(?:')|(?:\")|(?:--)|(?:;)",
    r"(?i)\bunion\b\s+\bselect\b",
    r"(?i)or\s+1=1",
    r"(?i)or\s+'1'='1",
    r"(?i)sleep\s*\(\s*\d+\s*\)",
]


def _detect_sqli(text: str) -> List[str]:
    hits: List[str] = []
    for pat in _SQLI_PATTERNS:
        if re.search(pat, text or "", flags=0):
            hits.append(pat)
    return hits


@app.post("/login")
async def login_submit(request: Request, payload: Dict[str, Any] = Body(...)) -> JSONResponse:
    global LAST_SQLI_ALERT
    email = str(payload.get("email", ""))
    password = str(payload.get("password", ""))
    joined = f"{email}\n{password}"
    matches = _detect_sqli(joined)

    ip = _client_ip(request)
    if matches:
        # Record latest alert with a suggested rule to block the source IP
        LAST_SQLI_ALERT = {
            "ip": ip,
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "patterns": matches,
            "payload_snippet": (password[:120] if password else email[:120]),
            "suggested_rule": {
                "type": "BLOCK_SQLI_IP",
                "rule": f"Block IP {ip} due to SQL injection attempt on /login",
                "severity": "HIGH",
                "ip": ip,
            },
        }

    # Demo: Always respond the same (do not reveal detection to user)
    return JSONResponse(content={"status": 200, "message": "Login processed (demo)."})


@app.get("/sqli-alert")
def get_sqli_alert() -> Dict[str, Any]:
    return {"alert": LAST_SQLI_ALERT}
