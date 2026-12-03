"""
External LLM Client Adapter
Provider-agnostic interface communicating with external LLMs across the trust boundary (PIIShield_Spec_v2.md §8).
Supports mock test mode, OpenAI, Groq, and Ollama/local backends.
"""

import os
import re
import httpx
from dotenv import load_dotenv
from typing import List, Dict, Any, Optional

load_dotenv()


class LLMClient:
    """Dispatches sanitized prompts to configured LLM providers."""

    def __init__(
        self,
        provider: Optional[str] = None,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
        default_model: Optional[str] = None,
    ):
        # Resolve Provider
        if provider:
            self.provider = provider.lower()
        elif os.getenv("LLM_PROVIDER"):
            self.provider = os.getenv("LLM_PROVIDER").lower()
        elif os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY"):
            self.provider = "gemini"
        elif os.getenv("GROQ_API_KEY"):
            self.provider = "groq"
        else:
            self.provider = "mock"

        # Resolve API Key based on provider
        if api_key:
            self.api_key = api_key
        elif self.provider == "gemini":
            self.api_key = os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY") or os.getenv("LLM_API_KEY", "")
        elif self.provider == "groq":
            self.api_key = os.getenv("GROQ_API_KEY") or os.getenv("LLM_API_KEY") or os.getenv("OPENAI_API_KEY", "")
        else:
            self.api_key = os.getenv("LLM_API_KEY") or os.getenv("OPENAI_API_KEY", "")

        # Resolve Base URL
        if base_url:
            self.base_url = base_url
        elif self.provider == "gemini":
            self.base_url = os.getenv("GEMINI_BASE_URL") or "https://generativelanguage.googleapis.com/v1beta/openai"
        elif self.provider == "groq":
            self.base_url = os.getenv("GROQ_BASE_URL") or os.getenv("LLM_BASE_URL") or "https://api.groq.com/openai/v1"
        else:
            self.base_url = os.getenv("LLM_BASE_URL") or os.getenv("OPENAI_BASE_URL") or "https://api.openai.com/v1"

        # Resolve default model
        if default_model:
            self.default_model = default_model
        elif self.provider == "gemini":
            self.default_model = os.getenv("GEMINI_MODEL") or "gemini-2.5-flash"
        elif self.provider == "groq":
            self.default_model = os.getenv("GROQ_MODEL") or "openai/gpt-oss-120b"
        else:
            self.default_model = os.getenv("LLM_MODEL") or "gpt-3.5-turbo"

    async def generate_completion(
        self,
        messages: List[Dict[str, str]],
        model: Optional[str] = None,
    ) -> str:
        """
        Sends sanitized messages across trust boundary and returns raw LLM response.
        Fails closed on network or API error (PIIShield_Spec_v2.md §2).
        """
        if self.provider == "mock" or not self.api_key:
            # Deterministic, safe mock response reflecting sanitized tokens
            last_user_msg = messages[-1]["content"] if messages else ""
            tokens = re.findall(r"⟦PII_[A-Z_]+_\d{2}⟧", last_user_msg)
            if tokens:
                token_str = ", ".join(tokens)
                return f"I have received your inquiry regarding {token_str}. Your request has been verified and processed securely."
            return "Thank you for contacting support. I have received your message and am ready to assist you."

        chosen_model = model if (model and model != "default") else self.default_model

        # Real upstream LLM call via httpx
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }
        payload = {
            "model": chosen_model,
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
