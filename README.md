# GRC Exception & Policy Waiver Management System

**Société Générale Hackathon | Track: Policy Governance & Risk Management**

---

## Problem Solved

Enterprise policy exceptions are managed in email threads and Excel sheets — no visibility, no lifecycle tracking, no alerts when they expire. This system centralises 100+ policy exceptions, scores their risk, flags anomalies, and generates audit-ready reports.

---

## Architecture

```
Frontend (HTML/CSS/JS)          Backend (Flask + SQLite)
  http://localhost:3001    ←→    http://localhost:5050
       Dashboard                    REST API (11 endpoints)
       Exception Registry           Risk Scoring Engine
       Risk Heatmap                 Alert Generator
       Audit Report                 Anomaly Detector
       New Exception Form           SQLite Database
```

---

## Quick Start

```bash
bash startup.sh
```

Then open: http://localhost:3001

Or manually:
```bash
# Terminal 1 – Backend
cd backend && python3 app.py

# Terminal 2 – Frontend
python3 -m http.server 3001 --directory frontend
```

---

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/health` | Health check |
| GET | `/api/exceptions` | List with filter/sort/pagination |
| POST | `/api/exceptions` | Create exception request |
| GET | `/api/exceptions/<id>` | Detail + audit trail |
| POST | `/api/exceptions/<id>/approve` | Approve exception |
| POST | `/api/exceptions/<id>/revoke` | Revoke exception |
| POST | `/api/exceptions/<id>/renew` | Renew exception |
| GET | `/api/analytics/summary` | Full dashboard analytics |
| GET | `/api/analytics/risk-heatmap` | Dept × Risk matrix |
| GET | `/api/alerts` | Active alerts |
| GET | `/api/report/audit` | Audit-ready report |
| GET | `/api/report/export` | CSV export |

---

## Risk Scoring Model

Score = **Risk Level** (6–40) + **Exception Type** (5–20) + **Duration Penalty** (0–20) + **No Renewal Penalty** (0–8) + **Stale Review Penalty** (0–10) + **Expired-but-Active Penalty** (+15)

| Score Range | Interpretation |
|-------------|----------------|
| 0–30 | Low risk |
| 30–55 | Medium risk |
| 55–75 | High risk |
| 75–100 | Critical — immediate action |

---

## Anomaly Detection (5 Types)

| Anomaly | Severity | Trigger |
|---------|----------|---------|
| `EXPIRED_ACTIVE_EXCEPTION` | Critical | Status=Active but expiry < today |
| `CRITICAL_RISK_EXCEPTION` | High | risk_level=Critical and Active |
| `LONG_RUNNING_EXCEPTION` | High | days_active > 180 and no renewal |
| `HIGH_RISK_LONG_EXCEPTION` | Medium | High risk, >90 days, no review in 60+ days |
| `STALLED_REVIEW` | Medium | Pending Review for > 30 days |

---

## Dataset

- **600 exceptions** spanning April 2025 – April 2026
- **34.7% anomalous** (208 exceptions flagged)
- 8 exception types across 12 departments
- Full lifecycle: Active, Expired, Pending Review, Revoked, Under Renewal

---

## Compliance Alignment

- **NIST AC-2**: Account lifecycle tracked end-to-end
- **NIST PL-4**: Justification required, approver logged
- **GDPR Article 25**: Privacy-by-design exceptions formally tracked
- **CIS Controls 1.1**: Complete exception inventory

---

## Tech Stack

- **Backend**: Python 3.x, Flask 2.3, SQLite
- **Frontend**: HTML5, CSS3, Vanilla JS, Chart.js
- **Risk Engine**: Custom rule-based scorer
- **Alerts**: Real-time badge + severity-sorted panel
