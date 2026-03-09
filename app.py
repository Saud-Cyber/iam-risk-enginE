import streamlit as st
import json
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from main import run_scan

# ─────────────────────────────────────────────
# PAGE CONFIG
# ─────────────────────────────────────────────
st.set_page_config(
    page_title="IAM Risk Intelligence",
    page_icon="🔐",
    layout="wide"
)

# ─────────────────────────────────────────────
# CUSTOM CSS
# ─────────────────────────────────────────────
st.markdown("""
<style>
    .stApp { background-color: #060d1a; color: #ccd6f6; }
    section[data-testid="stSidebar"] { background-color: #0d1b2e; }
    header[data-testid="stHeader"] { background: transparent; }

    div[data-testid="metric-container"] {
        background: #0d1b2e;
        border: 1px solid #1e3a5f;
        border-radius: 10px;
        padding: 14px 18px;
    }
    div[data-testid="metric-container"] label {
        color: #6b8cae !important;
        font-size: 11px !important;
        letter-spacing: 1.5px;
        text-transform: uppercase;
        font-family: monospace;
    }
    div[data-testid="metric-container"] [data-testid="stMetricValue"] {
        font-size: 32px !important;
        font-weight: 700 !important;
    }

    .stDataFrame { background: #0d1b2e; }

    .stButton button {
        background: transparent;
        border: 1px solid #00d4ff;
        color: #00d4ff;
        font-family: monospace;
        letter-spacing: 1px;
        transition: all 0.2s;
    }
    .stButton button:hover {
        background: #00d4ff;
        color: #060d1a;
    }

    hr { border-color: #1e3a5f; }
    h2, h3 { color: #00d4ff !important; letter-spacing: 1px; }
    details { background: #0d1b2e; border: 1px solid #1e3a5f; border-radius: 8px; }

    .reason-card {
        background: #0d1b2e;
        border-left: 3px solid;
        border-radius: 6px;
        padding: 12px 16px;
        margin-bottom: 10px;
        font-size: 15px;
        line-height: 1.6;
    }
</style>
""", unsafe_allow_html=True)

# ─────────────────────────────────────────────
# CONTEXT-AWARE REASON GENERATOR
# ─────────────────────────────────────────────
def get_plain_english_reasons(user, data, user_paths):
    """Returns 2-3 plain English reasons explaining the risk score."""
    level = data.get("level", "Low")
    score = data.get("score", 0)
    conf  = int(data.get("confidence", 0) * 100)

    path_types          = [p["type"] for p in user_paths]
    has_direct_admin    = "DirectAdmin"         in path_types
    has_priv_escalation = "PrivilegeEscalation" in path_types
    has_wildcard        = "WildcardPolicy"       in path_types

    reasons = []

    # Reason 1 — overall score explanation
    if level == "Critical":
        reasons.append(("🔴", "#ff3b5c",
            f"<b>{user} has a Critical risk score of {score}/100.</b> "
            "This is the highest alert level — this account has multiple serious security "
            "problems that need to be fixed immediately before an attacker can exploit them."
        ))
    elif level == "High":
        reasons.append(("🟠", "#ff8c42",
            f"<b>{user} scored {score}/100 — High risk.</b> "
            "This account has significant security weaknesses. If an attacker gets access "
            "to this account, they could cause serious damage to the organisation."
        ))
    elif level == "Medium":
        reasons.append(("🟡", "#ffd166",
            f"<b>{user} scored {score}/100 — Medium risk.</b> "
            "This account has some issues that are not critical right now, but should be "
            "reviewed before they grow into a bigger problem."
        ))
    else:
        reasons.append(("🟢", "#06d6a0",
            f"<b>{user} scored {score}/100 — Low risk.</b> "
            "This account looks mostly safe. There are minor areas to watch, "
            "but no urgent action is required at this time."
        ))

    # Reason 2 — what specifically caused it
    if has_direct_admin:
        reasons.append(("⚠️", "#ff3b5c",
            "<b>This user has direct Admin access.</b> "
            "Think of it like giving someone a master key to your entire building — "
            "they can open every door, read every file, and change anything. "
            "Admin access should only be given to a very small number of trusted people."
        ))
    elif has_priv_escalation:
        reasons.append(("📈", "#ff8c42",
            "<b>This user can escalate their own privileges.</b> "
            "Even if they don't have admin access today, they have permissions that allow "
            "them to give themselves more power without any approval. "
            "It's like an employee who can promote themselves."
        ))
    elif has_wildcard:
        reasons.append(("🔓", "#ffd166",
            "<b>This user has a wildcard policy attached.</b> "
            "A wildcard policy means this account was granted permission to do "
            "\"everything\" instead of only specific tasks. "
            "This is like handing someone a blank cheque — very risky."
        ))
    else:
        reasons.append(("🔑", "#ffd166" if level == "Medium" else "#06d6a0",
            "<b>Some basic security settings may not be fully enforced.</b> "
            "This could mean the account's password policy is weak, old access keys "
            "haven't been rotated, or MFA (the extra login verification step) "
            "isn't turned on."
        ))

    # Reason 3 — confidence & recommended action
    if conf >= 90:
        reasons.append(("🎯", "#00d4ff",
            f"<b>The system is {conf}% confident in this assessment.</b> "
            "Multiple independent checks all flagged this account. "
            "The recommended action is to review this user's permissions immediately "
            "and remove anything they don't need for their day-to-day job."
        ))
    elif conf >= 70:
        reasons.append(("🔍", "#00d4ff",
            f"<b>Confidence level: {conf}%.</b> "
            "Several checks raised concerns. It is worth scheduling a security review "
            "of what this account can access and making sure only necessary "
            "permissions are kept."
        ))
    else:
        reasons.append(("ℹ️", "#6b8cae",
            f"<b>Confidence level: {conf}%.</b> "
            "Only a few minor issues were detected. Regular monitoring is enough for now, "
            "but keep an eye on this account as more activity is logged over time."
        ))

    return reasons


# ─────────────────────────────────────────────
# HEADER
# ─────────────────────────────────────────────
col_title, col_btn = st.columns([5, 1])

with col_title:
    st.markdown("## 🔐 IAM Risk Intelligence Platform")
    st.markdown(
        "<span style='font-family:monospace;font-size:12px;color:#6b8cae;'>"
        "CLOUD IDENTITY SECURITY · SIMULATION MODE</span>",
        unsafe_allow_html=True
    )

with col_btn:
    st.markdown("<br>", unsafe_allow_html=True)
    if st.button("▶ Run IAM Scan"):
        with st.spinner("Running scan..."):
            run_scan()
        st.success("✅ Scan complete")
        st.rerun()

st.markdown("---")

# ─────────────────────────────────────────────
# LOAD DATA
# ─────────────────────────────────────────────
try:
    with open("reports/report.json") as f:
        report = json.load(f)
except:
    report = {}

try:
    with open("reports/attack_paths.json") as f:
        attack_paths = json.load(f)
except:
    attack_paths = []

# ─────────────────────────────────────────────
# PREPARE DATAFRAME
# ─────────────────────────────────────────────
table_data = []
for user, data in report.items():
    if not isinstance(data, dict):
        continue
    if user == "ORG_SECURITY":
        continue
    table_data.append({
        "User":       user,
        "Risk Score": data.get("score"),
        "Raw Score":  data.get("raw_score"),
        "Risk Level": data.get("level"),
        "Confidence": f"{int(data.get('confidence', 0) * 100)}%"
    })

df = pd.DataFrame(table_data)

level_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
level_colors = {
    "Critical": "#ff3b5c",
    "High":     "#ff8c42",
    "Medium":   "#ffd166",
    "Low":      "#06d6a0"
}

if not df.empty:
    df["_order"] = df["Risk Level"].map(level_order)
    df = df.sort_values("_order").drop(columns=["_order"])

# ─────────────────────────────────────────────
# KPI CARDS
# ─────────────────────────────────────────────
counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
for user, data in report.items():
    if not isinstance(data, dict) or user == "ORG_SECURITY":
        continue
    lvl = data.get("level")
    if lvl in counts:
        counts[lvl] += 1

total_users = sum(counts.values())

k1, k2, k3, k4, k5, k6 = st.columns(6)
k1.metric("Total Identities", total_users)
k2.metric("🔴 Critical",      counts["Critical"])
k3.metric("🟠 High",          counts["High"])
k4.metric("🟡 Medium",        counts["Medium"])
k5.metric("🟢 Low",           counts["Low"])
k6.metric("CIS Compliance",   "40%")

st.markdown("---")

# ─────────────────────────────────────────────
# FILTER + TABLE
# ─────────────────────────────────────────────
st.markdown("### ⬡ Identity Risk Table")

filter_col, sort_col = st.columns([3, 2])

with filter_col:
    filter_level = st.selectbox(
        "Filter by Risk Level",
        ["ALL", "Critical", "High", "Medium", "Low"],
        label_visibility="collapsed"
    )

with sort_col:
    sort_by = st.selectbox(
        "Sort by",
        ["Risk Score ↓", "Risk Level", "User Name"],
        label_visibility="collapsed"
    )

filtered_df = df.copy()

if filter_level != "ALL":
    filtered_df = filtered_df[filtered_df["Risk Level"] == filter_level]

if sort_by == "Risk Score ↓":
    filtered_df = filtered_df.sort_values("Risk Score", ascending=False)
elif sort_by == "Risk Level":
    filtered_df["_order"] = filtered_df["Risk Level"].map(level_order)
    filtered_df = filtered_df.sort_values("_order").drop(columns=["_order"])
elif sort_by == "User Name":
    filtered_df = filtered_df.sort_values("User")

def color_level(val):
    colors = {
        "Critical": "background-color: rgba(255,59,92,0.15); color: #ff3b5c; font-weight:700",
        "High":     "background-color: rgba(255,140,66,0.15); color: #ff8c42; font-weight:700",
        "Medium":   "background-color: rgba(255,209,102,0.15); color: #ffd166; font-weight:700",
        "Low":      "background-color: rgba(6,214,160,0.15); color: #06d6a0; font-weight:700",
    }
    return colors.get(val, "")

styled_df = filtered_df.style.applymap(color_level, subset=["Risk Level"])
st.dataframe(styled_df, use_container_width=True, height=360)

st.markdown("---")

# ─────────────────────────────────────────────
# VISUALIZATIONS  (button-driven, one at a time)
# ─────────────────────────────────────────────
st.markdown("### 📊 Visualizations")
st.markdown(
    "<span style='font-family:monospace;font-size:12px;color:#6b8cae;'>"
    "Click a button to view that chart.</span>",
    unsafe_allow_html=True
)
st.markdown("<br>", unsafe_allow_html=True)

viz_col1, viz_col2, viz_col3 = st.columns(3)
show_pie   = viz_col1.button("🥧  Risk Distribution Chart")
show_bar   = viz_col2.button("📊  User Risk Score Graph")
show_paths = viz_col3.button("🕸  Identity Attack Paths")

# Pie chart
if show_pie:
    risk_counts_chart = (
        df["Risk Level"]
        .value_counts()
        .reindex(["Critical", "High", "Medium", "Low"], fill_value=0)
    )
    fig_pie = go.Figure(go.Pie(
        labels=risk_counts_chart.index,
        values=risk_counts_chart.values,
        hole=0.55,
        marker=dict(colors=["#ff3b5c", "#ff8c42", "#ffd166", "#06d6a0"]),
        textfont=dict(family="monospace", size=12)
    ))
    fig_pie.update_layout(
        paper_bgcolor="#0d1b2e",
        plot_bgcolor="#0d1b2e",
        font_color="#ccd6f6",
        legend=dict(font=dict(family="monospace", size=11)),
        margin=dict(t=30, b=20),
        title=dict(text="Risk Distribution", font=dict(color="#00d4ff", size=14))
    )
    st.plotly_chart(fig_pie, use_container_width=True)

# Bar chart
if show_bar:
    bar_df = df.sort_values("Risk Score", ascending=False)
    fig_bar = px.bar(
        bar_df,
        x="User",
        y="Risk Score",
        color="Risk Level",
        color_discrete_map=level_colors
    )
    fig_bar.update_layout(
        paper_bgcolor="#0d1b2e",
        plot_bgcolor="#0d1b2e",
        font_color="#ccd6f6",
        xaxis=dict(tickfont=dict(family="monospace", size=9), gridcolor="#1e3a5f"),
        yaxis=dict(tickfont=dict(family="monospace", size=9), gridcolor="#1e3a5f", range=[0, 110]),
        legend=dict(font=dict(family="monospace", size=11)),
        margin=dict(t=30, b=20),
        title=dict(text="User Risk Scores", font=dict(color="#00d4ff", size=14))
    )
    st.plotly_chart(fig_bar, use_container_width=True)

# Attack paths table (no summary bar chart)
if show_paths:
    if attack_paths:
        path_type_colors = {
            "DirectAdmin":         "#ff3b5c",
            "PrivilegeEscalation": "#ff8c42",
            "WildcardPolicy":      "#ffd166"
        }
        path_df = pd.DataFrame(attack_paths)
        path_df.columns = ["Source User", "Target Privilege", "Attack Type"]

        def color_attack_type(val):
            c = path_type_colors.get(val, "#6b8cae")
            return f"color: {c}; font-weight: 700; font-family: monospace"

        styled_paths = path_df.style.applymap(color_attack_type, subset=["Attack Type"])
        st.dataframe(styled_paths, use_container_width=True)
    else:
        st.info("No attack paths found. Run a scan first.")

st.markdown("---")

# ─────────────────────────────────────────────
# USER DETAIL INSPECTOR  (at the bottom)
# ─────────────────────────────────────────────
st.markdown("### ◈ User Detail Inspector")
st.markdown(
    "<span style='font-family:monospace;font-size:12px;color:#6b8cae;'>"
    "Select any user below to see their risk score explained in plain English.</span>",
    unsafe_allow_html=True
)
st.markdown("<br>", unsafe_allow_html=True)

user_list     = [u for u in report if isinstance(report[u], dict) and u != "ORG_SECURITY"]
selected_user = st.selectbox(
    "Select a user",
    ["-- select a user --"] + sorted(user_list),
    label_visibility="collapsed"
)

if selected_user != "-- select a user --":
    udata      = report[selected_user]
    user_paths = [p for p in attack_paths if p["source"] == selected_user]
    lvl        = udata.get("level", "Low")
    lvl_color  = level_colors.get(lvl, "#6b8cae")

    # Score metrics
    d1, d2, d3 = st.columns(3)
    d1.metric("Risk Score",  udata.get("score"))
    d2.metric("Raw Score",   udata.get("raw_score"))
    d3.metric("Confidence",  f"{int(udata.get('confidence', 0) * 100)}%")

    st.markdown("<br>", unsafe_allow_html=True)

    # Risk badge
    st.markdown(
        f"<span style='background:rgba(0,0,0,0.3);border:1px solid {lvl_color};"
        f"color:{lvl_color};padding:5px 18px;border-radius:20px;"
        f"font-family:monospace;font-size:14px;font-weight:700;'>{lvl} Risk</span>",
        unsafe_allow_html=True
    )

    st.markdown("<br>", unsafe_allow_html=True)

    # Section label
    st.markdown(
        "<span style='font-family:monospace;font-size:11px;color:#6b8cae;"
        "letter-spacing:1.5px;text-transform:uppercase;'>Why this score?</span>",
        unsafe_allow_html=True
    )
    st.markdown("<br>", unsafe_allow_html=True)

    # Plain-English reason cards
    reasons = get_plain_english_reasons(selected_user, udata, user_paths)
    for icon, color, text in reasons:
        st.markdown(
            f"<div class='reason-card' style='border-left-color:{color};'>"
            f"{icon}&nbsp; {text}"
            f"</div>",
            unsafe_allow_html=True
        )

    # Attack paths for this user
    if user_paths:
        st.markdown("<br>", unsafe_allow_html=True)
        st.markdown(
            "<span style='font-family:monospace;font-size:11px;color:#6b8cae;"
            "letter-spacing:1.5px;text-transform:uppercase;'>Attack Paths Detected</span>",
            unsafe_allow_html=True
        )
        st.markdown("<br>", unsafe_allow_html=True)
        for p in user_paths:
            type_color = {
                "DirectAdmin":         "#ff3b5c",
                "PrivilegeEscalation": "#ff8c42",
                "WildcardPolicy":      "#ffd166"
            }.get(p["type"], "#6b8cae")
            st.markdown(
                f"<div style='font-family:monospace;font-size:12px;padding:7px 14px;"
                f"background:rgba(255,59,92,0.05);border:1px solid rgba(255,59,92,0.2);"
                f"border-radius:4px;margin-bottom:5px;'>"
                f"{p['source']} <span style='color:#ff3b5c;'>→</span> {p['target']} "
                f"<span style='color:{type_color};margin-left:14px;'>[{p['type']}]</span>"
                f"</div>",
                unsafe_allow_html=True
            )

st.markdown("---")
st.markdown(
    "<div style='text-align:center;font-family:monospace;font-size:11px;color:#1e3a5f;'>"
    "IAM Risk Intelligence Platform · Simulation Mode · Mohammed Saud</div>",
    unsafe_allow_html=True
)