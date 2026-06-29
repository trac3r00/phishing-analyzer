"""
🛡️ AI Phishing Email Analyzer
Streamlit web UI — paste email text, get a risk report.
"""

import streamlit as st

from analyzer.url_extractor import extract_urls, analyze_urls
from analyzer.keyword_detector import detect_keywords
from analyzer.risk_scorer import score_email, RiskLevel
from analyzer.ai_explainer import is_ollama_available, explain_with_ollama


# ── Page config ─────────────────────────────────────────────────
st.set_page_config(
    page_title="AI Phishing Email Analyzer",
    page_icon="🛡️",
    layout="wide",
)

# ── Sample phishing email ──────────────────────────────────────
SAMPLE_EMAIL = """From: security-alert@paypa1-support.xyz
Subject: URGENT: Your account has been suspended!

Dear Valued Customer,

We detected unauthorized access to your PayPal account. Your account has been 
temporarily suspended for your protection.

To restore access, you must verify your identity immediately by clicking the 
link below:

    http://paypa1-support.xyz/verify?id=3829481&user=victim@email.com
    https://bit.ly/3xR9fake

If you do not act within 24 hours, your account will be permanently closed and 
legal action may be taken.

Please also download the attached security form and enable macros to complete 
the verification process.

Sincerely,
PayPal Security Team
Customer Support Department
"""

# ── Sidebar ─────────────────────────────────────────────────────
with st.sidebar:
    st.title("🛡️ Phishing Analyzer")
    st.markdown("---")
    st.markdown("""
    **How it works:**
    1. Paste a suspicious email
    2. Click **Analyze**
    3. Get a risk score + breakdown

    **Checks performed:**
    - 🔗 URL extraction & analysis
    - 🔑 Phishing keyword detection
    - 📊 Composite risk scoring
    - 🤖 AI explanation *(optional)*
    """)

    ollama_available = is_ollama_available()
    use_ollama = st.checkbox(
        "🤖 Enable AI Explanation (Ollama)",
        value=False,
        disabled=not ollama_available,
        help="Requires Ollama running locally with a model pulled.",
    )
    if not ollama_available:
        st.caption("⚠️ Ollama not detected. Install from ollama.com and pull a model.")
    if use_ollama:
        ollama_model = st.text_input("Ollama model", value="llama3.2")
    else:
        ollama_model = "llama3.2"

    st.markdown("---")
    st.caption("⚠️ Use fake/sample emails only.\nDo not paste real customer data.")


# ── Session state init ──────────────────────────────────────────
if "report" not in st.session_state:
    st.session_state.report = None
    st.session_state.email_snapshot = ""


def run_analysis():
    """Callback: run analysis and store results in session_state."""
    text = st.session_state.get("email_box", "")
    if not text.strip():
        st.session_state.report = None
        return
    urls = extract_urls(text)
    url_findings = analyze_urls(urls)
    keyword_hits = detect_keywords(text)
    st.session_state.report = score_email(url_findings, keyword_hits)
    st.session_state.email_snapshot = text


def load_sample():
    """Callback: prefill sample email."""
    st.session_state.email_box = SAMPLE_EMAIL


# ── Main UI ─────────────────────────────────────────────────────
st.title("AI Phishing Email Analyzer")
st.markdown("Paste a suspicious email below. The analyzer will extract URLs, "
            "detect phishing keywords, and calculate a risk score.")

email_text = st.text_area(
    "📧 Email Content",
    height=350,
    placeholder="Paste suspicious email text here...",
    key="email_box",
)

col_btn1, col_btn2, _ = st.columns([1, 1, 2])
with col_btn1:
    st.button(
        "🔍 Analyze Email", type="primary", use_container_width=True,
        on_click=run_analysis,
    )
with col_btn2:
    st.button("📋 Load Sample", use_container_width=True, on_click=load_sample)

st.markdown("---")

# ── Display results from session state ──────────────────────────
report = st.session_state.report
if report is not None:
    color_map = {
        RiskLevel.LOW: ("green", "✅"),
        RiskLevel.MEDIUM: ("orange", "⚠️"),
        RiskLevel.HIGH: ("red", "🚨"),
    }
    color, emoji = color_map[report.level]

    st.markdown(
        f"## {emoji} Risk Level: "
        f"<span style='color:{color};font-weight:bold'>{report.level.value}</span>"
        f" &nbsp;·&nbsp; Score: **{report.total_score}**",
        unsafe_allow_html=True,
    )

    col_url, col_kw = st.columns(2)

    with col_url:
        st.markdown("### 🔗 URL Analysis")
        if report.url_findings:
            for f in report.url_findings:
                if f.risk_points > 0:
                    flags = []
                    if f.suspicious_tld:
                        flags.append("🔴 Suspicious TLD")
                    if f.is_shortener:
                        flags.append("🟡 URL Shortener")
                    if f.is_ip_based:
                        flags.append("🔴 IP-based URL")
                    if f.has_at_sign:
                        flags.append("🔴 @ redirect trick")
                    st.warning(f"**{f.domain}** — {', '.join(flags)} (+{f.risk_points} pts)")
                else:
                    st.info(f"**{f.domain}** — No issues detected")
        else:
            st.success("No URLs found in the email.")

    with col_kw:
        st.markdown("### 🔑 Keyword Indicators")
        if report.keyword_hits:
            cat_emoji_map = {
                "urgency": "⏰",
                "credential_harvesting": "🎣",
                "impersonation": "🎭",
                "threat": "⚡",
                "lure": "🎁",
                "link_pressure": "🔗",
            }
            for h in report.keyword_hits:
                icon = cat_emoji_map.get(h.category, "•")
                st.markdown(
                    f"- {icon} **\"{h.keyword}\"** "
                    f"[{h.category}] ×{h.count} (+{h.risk_points} pts)"
                )
        else:
            st.success("No phishing keywords detected.")

    # Optional AI explanation
    if use_ollama and ollama_available:
        st.markdown("### 🤖 AI Explanation")
        with st.spinner("Asking local AI for explanation..."):
            summary = "\n".join(report.summary_lines)
            explanation = explain_with_ollama(
                st.session_state.email_snapshot, summary, ollama_model,
            )
        st.markdown(explanation)
