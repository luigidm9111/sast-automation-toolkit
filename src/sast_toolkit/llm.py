"""Optional, disableable AI layer. OpenAI-compatible chat completions via urllib.

Configuration only through environment variables: LLM_API_BASE, LLM_API_KEY,
LLM_MODEL (optional). Without LLM_API_KEY the client is disabled and every
caller falls back to the deterministic output.
"""
import json
import os
import urllib.request


class LLMClient:
    def __init__(self, base=None, key=None, model=None, timeout=60, enabled=True):
        self.base = (base or os.environ.get("LLM_API_BASE", "https://api.openai.com/v1")).rstrip("/")
        self.key = key if key is not None else os.environ.get("LLM_API_KEY", "")
        self.model = model or os.environ.get("LLM_MODEL", "gpt-4o-mini")
        self.timeout = timeout
        self._enabled = enabled

    @property
    def enabled(self):
        return bool(self._enabled and self.key)

    def chat(self, system, user):
        if not self.enabled:
            raise RuntimeError("AI layer disabled (no LLM_API_KEY or --no-ai)")
        body = json.dumps({
            "model": self.model, "temperature": 0.2,
            "messages": [{"role": "system", "content": system},
                         {"role": "user", "content": user}],
        }).encode()
        req = urllib.request.Request(
            self.base + "/chat/completions", data=body, method="POST",
            headers={"Content-Type": "application/json",
                     "Authorization": "Bearer " + self.key})
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            data = json.loads(resp.read().decode())
        return data["choices"][0]["message"]["content"].strip()
