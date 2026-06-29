# 🛡️ AI Phishing Email Analyzer

> One-machine project: Python app + detection logic + optional local AI explanation

![Python](https://img.shields.io/badge/Python-3.11+-blue)
![Streamlit](https://img.shields.io/badge/Streamlit-UI-red)
![Ollama](https://img.shields.io/badge/Ollama-optional-purple)
![Portfolio](https://img.shields.io/badge/Portfolio-ready-green)

## What It Does

Paste a suspicious email → get an instant risk report:

| Component | Function |
|-----------|----------|
| **Web UI** | Streamlit interface — paste email text |
| **URL Extraction** | Finds all URLs, flags suspicious TLDs, shorteners, IP-based URLs |
| **Keyword Detection** | Scans for 40+ phishing patterns across 6 categories |
| **Risk Scoring** | Composite score → **Low / Medium / High** verdict |
| **AI Explanation** | Optional Ollama integration — explains red flags in plain English |

## Quick Start

```bash
# Clone and setup
git clone https://github.com/trac3r00/phishing-analyzer.git
cd phishing-analyzer
python3 -m venv .venv && source .venv/bin/activate
pip install streamlit requests

# Run the app
streamlit run app.py
```

Open http://localhost:8501 in your browser.

### Optional: Enable AI Explanation

```bash
# Install Ollama (https://ollama.com)
ollama pull llama3.2
pip install ollama

# Toggle the AI checkbox in the sidebar
```

## Architecture

```
Fake Suspicious Email (sample only)
        │ input
        ▼
   ┌─────────────┐
   │   Web UI     │
   │  Streamlit   │
   │  paste email │
   └──────┬──────┘
          │ analyze
          ▼
   ┌─────────────────┐
   │ Python Analyzer  │
   │ extract + score  │
   │   indicators     │
   ├─────┬─────┬─────┤
   │ URL │ Key │Risk │
   │Extr.│Detec│Scor.│
   └─────┴──┬──┴─────┘
            │ output
            ▼
   ┌─────────────────┐
   │   Risk Report    │
   │ Low/Medium/High  │
   └─────────────────┘
            │ explain (optional)
            ▼
   ┌─────────────────┐
   │ Optional Local AI│
   │ Ollama explains  │
   │ the red flags    │
   └─────────────────┘
```

## Detection Categories

| Category | Examples | Weight |
|----------|----------|--------|
| ⏰ Urgency | "act now", "expires", "final notice" | 2-3 |
| 🎣 Credential Harvesting | "verify your account", "SSN", "credit card" | 2-4 |
| 🎭 Impersonation | "Dear Customer", brand names | 1-2 |
| ⚡ Threat | "unauthorized access", "legal action", "account locked" | 2-3 |
| 🎁 Lure | "you've won", "free prize", "inheritance" | 2-3 |
| 🔗 Link Pressure | "click here", "enable macros", "open attached" | 2-3 |

## URL Analysis

- **Suspicious TLDs**: `.xyz`, `.top`, `.click`, `.tk`, `.ml`, etc.
- **URL Shorteners**: `bit.ly`, `tinyurl.com`, `t.co`, etc.
- **IP-based URLs**: `http://192.168.x.x/...`
- **@ redirect trick**: `http://legit@evil.com/...`

## Running Tests

```bash
source .venv/bin/activate
pytest tests/ -v
```

## Project Structure

```
phishing-analyzer/
├── app.py                    # Streamlit web UI
├── analyzer/
│   ├── __init__.py
│   ├── url_extractor.py      # URL extraction + analysis
│   ├── keyword_detector.py   # Phishing keyword detection
│   ├── risk_scorer.py        # Composite risk scoring
│   └── ai_explainer.py       # Optional Ollama integration
├── tests/
│   └── test_analyzer.py      # 13 test cases
├── samples.py                # Sample phishing emails for demo
├── pyproject.toml
└── README.md
```

## Portfolio Evidence

- ✅ Working Streamlit web application
- ✅ 13 passing test cases (URL, keyword, scoring)
- ✅ 40+ phishing detection patterns
- ✅ Clean Python architecture (analyzer module)
- ✅ Optional AI integration (Ollama)
- ✅ Sample phishing emails included
- ✅ Comprehensive README with architecture

## Safety Note

⚠️ **Use fake/sample emails only.** Do not paste real customer or user emails into this tool or any public AI service.

## License

MIT
