# Intelligent WAF with ML-Driven Rule Recommendation

An end-to-end Web Application Firewall (WAF) demo that combines
Machine Learning, explainable risk scoring, human-in-the-loop approval,
and real HTTP enforcement (403 blocking).

This project demonstrates how modern WAF systems detect suspicious
traffic, recommend security rules, and enforce them safely without
exposing internal logic to end users.

---

## Key Features

- ML-based anomaly detection (Isolation Forest)
- Deterministic risk scoring (0–100)
- Explainability (human-readable reasons)
- Automatic WAF rule recommendation
- Admin approval before enforcement
- Real HTTP 403 Access Denied blocking
- Public website with no ML exposure
- Clean separation of detection, decision, and enforcement

---

## System Architecture (Conceptual)

User Browser  
→ Public Website (/login, /home)  
→ Protected API (/api/data)  
→ WAF Simulator (Rules)  
→ Backend API  

Admin / Security Team  
→ /run-demo (ML Detection)  
→ /approve-rule (Rule Approval)

---

## Project Structure

Hackathon/
│
├── Phase 1/
│   ├── traffic_generator.py
│   ├── feature_extractor.py
│   └── ml_engine.py
│
├── Phase 2/
│   ├── risk_scoring.py
│   ├── explainability.py
│   ├── rule_recommender.py
│   └── decision_engine.py
│
├── Phase 3/
│   ├── rule_store.py
│   └── waf_simulator.py
│
├── User Website/
│   ├── login.html
│   └── home.html
│
├── app.py
└── Guide.md

---

## How the System Works

### Phase 1 – Detection (Admin Only)

- Traffic is generated and analyzed
- ML model detects abnormal patterns
- Features are extracted per IP

Endpoint:
GET /run-demo

Output:
- Anomaly flag
- Risk score
- Reasons
- Suggested WAF rule

No blocking happens here.

---

### Phase 2 – Decision Intelligence

- Risk score calculated (0–100)
- Reasons generated in plain English
- Best WAF rule is recommended
- Confidence level assigned (LOW / MEDIUM / HIGH)

This phase explains *why* traffic is dangerous.

---

### Phase 3 – Enforcement (Live Traffic)

- Admin approves a rule
- Rule is stored in WAF
- Live user traffic is checked against rules
- Matching traffic is blocked with HTTP 403

Endpoint:
GET /api/data

---

## Public vs Admin Access

Users can access:
- /login
- /home
- /api/data

Users NEVER see:
- ML output
- Risk scores
- Rules
- Decision logic

Admins use:
- /run-demo
- /approve-rule
- /rules
- /clear-rules

---

## How to Run the Project

Install dependencies:

pip install fastapi uvicorn numpy scikit-learn

Start the server:

uvicorn app:app --reload

---

## Demo Flow (Recommended)

1. Open /home
2. Call /api/data → 200 OK
3. Run /run-demo → view suggested rule
4. Approve rule using /approve-rule
5. Call /api/data with high count → 403 Access Denied

---

## Example Blocked Request

/api/data?count=150&unique_paths=6&avg_payload=1400&avg_gap=0.05

Response:

403 Access Denied

---

## Why This Design

- ML is used for detection, not direct blocking
- Human approval prevents false positives
- WAF enforcement is fast and reliable
- Matches real-world WAF architecture (Cloudflare, AWS WAF)

---

## Future Improvements

- Persistent rule storage (database)
- Admin dashboard UI
- Auto-block for very high risk scores
- Feedback loop for ML retraining

---

## Conclusion

This project demonstrates a realistic, explainable, and safe
ML-assisted WAF system that bridges research and real-world security
deployment.
