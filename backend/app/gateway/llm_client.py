"""
External LLM Client Adapter
Provider-agnostic interface communicating with external LLMs across the trust boundary (PIIShield_Spec_v2.md §8).
Supports mock test mode, OpenAI, Groq, and Ollama/local backends.
"""

import os
import httpx
from typing import List, Dict, Any, Optional


class LLMClient:
    """Dispatches sanitized prompts to configured LLM providers."""

    def __init__(
        self,
        provider: Optional[str] = None,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
    ):
        self.provider = provider or os.getenv("LLM_PROVIDER", "mock").lower()
        self.api_key = api_key or os.getenv("OPENAI_API_KEY", "")
        self.base_url = base_url or os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1")

    async def generate_completion(
        self,
        messages: List[Dict[str, str]],
        model: str = "gpt-3.5-turbo",
    ) -> str:
        """
        Sends sanitized messages across trust boundary and returns raw LLM response.
        Fails closed on network or API error (PIIShield_Spec_v2.md §2).
        """
        if self.provider == "mock" or not self.api_key:
            # Deterministic, safe mock response reflecting sanitized tokens
            last_user_msg = messages[-1]["content"] if messages else ""
            # Extract any tokens present to simulate real LLM reflection
            import re
            tokens = re.findall(r"⟦PII_[A-Z_]+_\d{2}⟧", last_user_msg)
            if tokens:
                token_str = ", ".join(tokens)
                return f"I have received your inquiry regarding {token_str}. Your request has been verified and processed securely."
            return "Thank you for contacting support. I have received your message and am ready to assist you."

        # Real upstream LLM call via httpx
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }
        payload = {
            "model": model,
            "messages": messages,
            "temperature": 0.2,
        }

        async with httpx.AsyncClient(timeout=30.0) as client:
            response = await client.post(
                f"{self.base_url.rstrip('/')}/chat/completions",
                headers=headers,
                json=payload,
            )
            if response.status_code != 200:
                raise RuntimeError(
                    f"Upstream LLM error (HTTP {response.status_code}): {response.text}"
                )
            data = response.json()
            return data["choices"][0]["message"]["content"]
