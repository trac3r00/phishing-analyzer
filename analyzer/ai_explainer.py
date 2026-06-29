"""Optional AI explanation via Ollama (local LLM)."""

from __future__ import annotations


def is_ollama_available() -> bool:
    """Check if Ollama Python package is installed and server is reachable."""
    try:
        import ollama  # noqa: F401
        # Quick connectivity test
        ollama.list()
        return True
    except Exception:
        return False


def explain_with_ollama(
    email_text: str,
    risk_summary: str,
    model: str = "llama3.2",
) -> str:
    """Ask a local Ollama model to explain the phishing red flags in plain English."""
    try:
        import ollama
    except ImportError:
        return "⚠️ Ollama package not installed. Run: pip install ollama"

    prompt = f"""You are a cybersecurity analyst explaining phishing email red flags 
to a non-technical person. Be concise and clear.

Here is the suspicious email:
---
{email_text[:3000]}
---

Here is the automated risk analysis:
---
{risk_summary}
---

Explain in plain English:
1. Why this email is suspicious
2. What specific red flags were detected
3. What the attacker is likely trying to do
4. What the recipient should do (do NOT click links, report it, etc.)

Keep it under 200 words."""

    try:
        response = ollama.chat(
            model=model,
            messages=[{"role": "user", "content": prompt}],
        )
        return response["message"]["content"]
    except Exception as e:
        return f"⚠️ Ollama error: {e}"
