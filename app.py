import requests
import pandas as pd
import plotly.express as px
import streamlit as st

from utils.nvd_client import fetch_cves, parse_cve
from utils.cisa_client import fetch_kev, filter_financial, parse_kev
from utils.finance_keywords import SEVERITY_COLORS

st.set_page_config(
    page_title="FinShield",
    page_icon="🛡",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.title("FinShield — Financial Sector Threat Intelligence")
st.caption("Real-time CVE tracking for banking, fintech, and payment infrastructure · NVD + CISA KEV")

# ── Sidebar controls ──────────────────────────────────────────────────────────
with st.sidebar:
    st.header("Filters")
    keyword = st.selectbox(
        "Focus area",
        ["payment", "financial", "oracle", "cisco", "authentication", "trading"],
    )
    days_back = st.slider("Lookback period (days)", 7, 90, 30)
    min_cvss = st.slider("Minimum CVSS score", 0.0, 10.0, 0.0, step=0.1)
    kev_only = st.checkbox("CISA KEV matches only")
    st.divider()
    st.caption("Data refreshes every hour.")


# ── Data loading ──────────────────────────────────────────────────────────────
@st.cache_data(ttl=3600, show_spinner=False)
def load_nvd(keyword, days_back):
    raw = fetch_cves(keyword, days_back)
    return [parse_cve(v) for v in raw]


@st.cache_data(ttl=3600, show_spinner=False)
def load_kev():
    raw = fetch_kev()
    return [parse_kev(v) for v in filter_financial(raw)]


with st.spinner("Fetching threat data…"):
    try:
        cves = load_nvd(keyword, days_back)
        kev_items = load_kev()
    except requests.exceptions.RequestException as e:
        st.error(f"Network error: {e}")
        st.stop()
    except Exception as e:
        st.error(f"Unexpected error: {e}")
        st.stop()

kev_ids = {k["id"] for k in kev_items}
df = pd.DataFrame(cves)

if df.empty:
    st.warning("No CVEs found for the selected filters.")
    st.stop()

df["published"] = pd.to_datetime(df["published"], errors="coerce")
df["cvss_score"] = pd.to_numeric(df["cvss_score"], errors="coerce")
df["in_kev"] = df["id"].isin(kev_ids)

if min_cvss > 0:
    df = df[df["cvss_score"] >= min_cvss]
if kev_only:
    df = df[df["in_kev"]]

if df.empty:
    st.warning("No CVEs match the current filters.")
    st.stop()

# ── Metrics ───────────────────────────────────────────────────────────────────
c1, c2, c3, c4 = st.columns(4)
c1.metric("Total CVEs", len(df))
c2.metric("Critical", int((df["severity"] == "CRITICAL").sum()))
c3.metric("CISA KEV Hits", int(df["in_kev"].sum()))
avg = df["cvss_score"].mean()
c4.metric("Avg CVSS", f"{avg:.1f}" if pd.notna(avg) else "—")

st.divider()

# ── Charts ────────────────────────────────────────────────────────────────────
left, right = st.columns([2, 1])

with left:
    trend = (
        df.dropna(subset=["published"])
        .groupby(df["published"].dt.date)
        .size()
        .reset_index(name="CVEs")
        .rename(columns={"published": "Date"})
    )
    fig_trend = px.line(
        trend, x="Date", y="CVEs",
        title=f'Daily CVEs — "{keyword}" (last {days_back} days)',
    )
    fig_trend.update_layout(height=300, showlegend=False)
    st.plotly_chart(fig_trend, use_container_width=True)

with right:
    sev_counts = df["severity"].value_counts().reset_index()
    sev_counts.columns = ["Severity", "Count"]
    fig_pie = px.pie(
        sev_counts, values="Count", names="Severity",
        color="Severity", color_discrete_map=SEVERITY_COLORS,
        title="Severity Breakdown", height=300,
    )
    st.plotly_chart(fig_pie, use_container_width=True)

st.divider()

# ── Data tables ───────────────────────────────────────────────────────────────
tab_cve, tab_kev = st.tabs([f"CVEs ({len(df)})", f"CISA KEV — Financial ({len(kev_items)})"])

with tab_cve:
    display = (
        df[["id", "severity", "cvss_score", "published", "in_kev", "description"]]
        .rename(columns={
            "id": "CVE ID", "severity": "Severity", "cvss_score": "CVSS",
            "published": "Published", "in_kev": "In KEV", "description": "Description",
        })
        .sort_values("CVSS", ascending=False)
    )
    st.dataframe(display, use_container_width=True, hide_index=True)

with tab_kev:
    if kev_items:
        kev_df = pd.DataFrame(kev_items)[
            ["id", "vendor", "product", "name", "date_added", "ransomware"]
        ].rename(columns={
            "id": "CVE ID", "vendor": "Vendor", "product": "Product",
            "name": "Vulnerability", "date_added": "Added", "ransomware": "Ransomware",
        })
        st.dataframe(kev_df, use_container_width=True, hide_index=True)
    else:
        st.info("No financial sector entries in CISA KEV matched the current keyword set.")
