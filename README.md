#  Cloud IAM Risk Intelligence Platform

A cybersecurity tool that simulates **AWS IAM security analysis** — detecting risky identities, privilege escalation paths, wildcard policies, and compliance gaps across a cloud organisation.

Built with **Python + Streamlit**. Designed for portfolio, internship applications, and security awareness demos.

---

##  Features

-  IAM risk scoring for every user (0–100 normalized score)
-  Risk levels: Critical / High / Medium / Low
-  CIS IAM compliance checks
-  Privilege escalation detection
-  Wildcard policy detection (`*:*`)
-  MFA enforcement analysis
-  Old access key detection
-  Identity attack path mapping
-  Interactive Streamlit dashboard with charts
-  Plain-English risk explanations for non-technical users

---

##  Dashboard Preview

| Section | Description |
|---|---|
| KPI Cards | Total users, Critical/High/Medium/Low counts, CIS score |
| Identity Risk Table | Sortable + filterable table with color-coded risk levels |
| Visualizations | Risk distribution chart, user score graph, attack path table |
| User Detail Inspector | Click any user → see plain-English reasons for their risk score |

---

##  Project Structure

```
cloud-iam-risk-platform/
│
├── app.py                  # Streamlit frontend (main entry point)
├── main.py                 # Scan orchestrator
├── mock_connector.py       # Loads mock IAM data
├── risk_engine.py          # Scores and classifies users
├── dashboard_generator.py  # Generates HTML report (optional)
├── requirements.txt        # Python dependencies
│
├── data/
│   └── mock_iam.json       # Simulated IAM dataset (NexaCore Technologies)
│
├── reports/
│   ├── report.json         # Generated risk report
│   └── attack_paths.json   # Generated attack path data
│
├── checks/
│   ├── admin_check.py
│   ├── mfa_check.py
│   ├── wildcard_check.py
│   ├── escalation_check.py
│   ├── old_key_check.py
│   ├── root_check.py
│   ├── password_policy_check.py
│   ├── cis_compliance.py
│   ├── attack_graph.py
│   ├── key_intelligence.py
│   ├── mfa_intelligence.py
│   ├── org_kpi.py
│   ├── policy_risk.py
│   └── smart_privilege_check.py
│
└── templates/
    └── dashboard_template.html   # Jinja2 HTML template
```

---

##  Setup & Installation

### 1. Clone the repository

```bash
git clone https://github.com/YOUR_USERNAME/cloud-iam-risk-platform.git
cd cloud-iam-risk-platform
```

### 2. Install dependencies

```bash
pip install -r requirements.txt
```

### 3. Run the Streamlit app

```bash
streamlit run app.py
```

### 4. Open in browser

Streamlit will automatically open at:
```
http://localhost:8501
```

---

##  Mock Dataset

The project uses a simulated IAM dataset for **NexaCore Technologies** — a fictional mid-size tech company with 30 users across 9 departments.

Each user has a unique ID in the format `NXC-[DEPT]-[NUMBER]`:

| ID Format | Department |
|---|---|
| `NXC-EXE-XXX` | Executive |
| `NXC-OPS-XXX` | DevOps |
| `NXC-ENG-XXX` | Engineering |
| `NXC-SRE-XXX` | SRE |
| `NXC-SEC-XXX` | Security |
| `NXC-DAT-XXX` | Data |
| `NXC-ML-XXX` | Machine Learning |
| `NXC-FIN-XXX` | Finance |
| `NXC-HR-XXX` | HR |
| `NXC-MKT-XXX` | Marketing |
| `NXC-QA-XXX` | QA |
| `NXC-INT-XXX` | Intern |
| `NXC-SVC-XXX` | Service Accounts |

Intentional red flags in the dataset include:
- An intern (`NXC-INT-001`) with AdministratorAccess and no MFA
- A CI/CD service account (`NXC-SVC-001`) with IAMFullAccess and keys never rotated
- DevOps engineers with wildcard policies and no MFA

---

##  How Risk Scoring Works

Each user is analysed across multiple security checks. Each check adds a weighted score:

| Check | What It Detects |
|---|---|
| Admin Check | Direct AdministratorAccess policy |
| MFA Check | MFA not enabled |
| Wildcard Check | Policies with `*` actions |
| Escalation Check | Permissions that allow self-promotion |
| Old Key Check | Access keys older than 90 days |
| Root Check | Root account misuse |
| Password Policy | Weak org-level password rules |
| CIS Compliance | CIS AWS Benchmark controls |

Raw scores are normalized to **0–100** and classified:

| Score | Level |
|---|---|
| 0 – 24 | 🟢 Low |
| 25 – 49 | 🟡 Medium |
| 50 – 74 | 🟠 High |
| 75 – 100 | 🔴 Critical |

---

##  Tech Stack

| Layer | Technology |
|---|---|
| Language | Python 3.10+ |
| Frontend | Streamlit |
| Charts | Plotly |
| Data | Pandas |
| Templating | Jinja2 |
| IAM Simulation | Custom mock JSON |

---

##  Author

Name : Mohammed Saud
B.Tech Computer Science & Business Systems
Ramrao Adik Institute of Technology, Navi Mumbai

Linkedin : www.linkedin.com/in/mohammed-saud-b10a13311
Github : https://github.com/Saud-Cyber

---

##  License

This project is licensed under the MIT License.