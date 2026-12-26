import abc
import json
import logging
import requests
import time
from typing import Optional, Tuple

log = logging.getLogger(__name__)

class AIProvider(abc.ABC):
    @abc.abstractmethod
    def generate(self, prompt: str, system_prompt: Optional[str] = None) -> Tuple[bool, str]:
        pass

    @abc.abstractmethod
    def is_available(self) -> Tuple[str, str]:
        pass
        
    @abc.abstractmethod
    def get_name(self) -> str:
        pass

class OllamaProvider(AIProvider):
    def __init__(self, host="http://localhost:11434", model="llama3"):
        self.host = host
        self.model = model
        
    def get_name(self) -> str:
        return f"Local (Ollama: {self.model})"
        
    def is_available(self) -> Tuple[str, str]:
        try:
            r = requests.get(f"{self.host}/api/tags", timeout=3)
            if r.status_code == 200:
                models = r.json().get("models", [])
                if any(m.get("name", "").startswith(self.model) for m in models):
                    # Do a tiny inference test
                    gen_r = requests.post(f"{self.host}/api/generate", json={"model": self.model, "prompt": "Reply only with: OK", "stream": False}, timeout=10)
                    if gen_r.status_code == 200:
                        return "READY", "Local model is available and responding."
                    return "ERROR", f"Model found but inference failed: {gen_r.status_code}"
                return "MODEL_NOT_FOUND", f"Model {self.model} not installed."
            return "ERROR", f"Ollama API returned {r.status_code}"
        except requests.exceptions.Timeout:
            return "TIMEOUT", "Connection to Ollama timed out."
        except requests.exceptions.ConnectionError:
            return "OFFLINE", "Cannot connect to Ollama. Is it running?"
        except Exception as e:
            return "ERROR", str(e)
            
    def generate(self, prompt: str, system_prompt: Optional[str] = None) -> Tuple[bool, str]:
        try:
            url = f"{self.host}/api/generate"
            payload = {
                "model": self.model,
                "prompt": prompt,
                "stream": False
            }
            if system_prompt:
                payload["system"] = system_prompt
                
            r = requests.post(url, json=payload, timeout=60)
            if r.status_code == 200:
                return True, r.json().get("response", "").strip()
            return False, f"HTTP {r.status_code}: {r.text}"
        except Exception as e:
            return False, str(e)

class GeminiProvider(AIProvider):
    MODELS = ["gemini-3.6-flash", "gemini-3.5-flash", "gemini-3.1-flash-lite"]

    def __init__(self, api_key: str):
        self.api_key = api_key
        self.base = "https://generativelanguage.googleapis.com/v1beta/models"
        self.active_model = self.MODELS[0]
        self._update_url()

    def _update_url(self):
        self.url = f"{self.base}/{self.active_model}:generateContent?key={self.api_key}"

    def get_name(self) -> str:
        return f"Cloud (Gemini {self.active_model})"

    def is_available(self) -> Tuple[str, str]:
        if not self.api_key or len(self.api_key) < 10:
            return "NOT_CONFIGURED", "API Key is missing or invalid."
            
        for model in self.MODELS:
            self.active_model = model
            self._update_url()
            
            # Retry the health check once in case of a transient 503 during startup
            for attempt in range(2):
                try:
                    r = requests.post(
                        self.url,
                        headers={"Content-Type": "application/json"},
                        json={"contents": [{"parts": [{"text": "Reply only with: OK"}]}]},
                        timeout=12
                    )
                    if r.status_code == 200:
                        return "READY", "Connection successful."
                    elif r.status_code in (503, 429, 404, 500, 502, 504):
                        if attempt == 0 and r.status_code not in (404, 429):
                            time.sleep(2)
                            continue
                        log.warning(f"Model {self.active_model} unavailable: HTTP {r.status_code}")
                        break
                    elif r.status_code in (400, 403, 401):
                        return "AUTHENTICATION_ERROR", "API Key is invalid or unauthorized."
                    else:
                        return "ERROR", f"HTTP {r.status_code}: {r.text[:100]}"
                except requests.exceptions.Timeout:
                    log.warning(f"Model {self.active_model} timeout during health check")
                    break
                except requests.exceptions.ConnectionError:
                    return "OFFLINE", "No internet connection to reach Gemini API."
                except Exception as e:
                    return "ERROR", str(e)
                    
        return "MODEL_UNAVAILABLE", "All configured AI models are temporarily overloaded or unavailable. Please try again shortly."

    def generate(self, prompt: str, system_prompt: Optional[str] = None) -> Tuple[bool, str]:
        if not self.api_key:
            return False, "API Key not configured."

        headers = {"Content-Type": "application/json"}
        payload = {
            "contents": [{"parts": [{"text": prompt}]}]
        }
        if system_prompt:
            payload["systemInstruction"] = {"parts": [{"text": system_prompt}]}

        start_idx = self.MODELS.index(self.active_model) if self.active_model in self.MODELS else 0
        last_error = ""
        
        for i in range(start_idx, len(self.MODELS)):
            self.active_model = self.MODELS[i]
            self._update_url()
            
            # 2 retries with exponential backoff: 2s, 4s
            max_retries = 2
            base_delay = 2.0

            for attempt in range(max_retries + 1):
                try:
                    r = requests.post(self.url, headers=headers, json=payload, timeout=60)

                    if r.status_code == 200:
                        data = r.json()
                        try:
                            text = data["candidates"][0]["content"]["parts"][0]["text"]
                            return True, text.strip()
                        except (KeyError, IndexError):
                            return False, "Malformed response from Gemini API."

                    if r.status_code in (429, 500, 502, 503, 504, 404):
                        last_error = f"HTTP {r.status_code}: The configured AI model is currently experiencing high demand. Please try again shortly."
                        if attempt < max_retries and r.status_code not in (404, 429):
                            log.warning(f"Gemini API transient error HTTP {r.status_code}. Retrying in {base_delay}s...")
                            time.sleep(base_delay)
                            base_delay *= 2
                            continue
                        else:
                            log.warning(f"Model {self.active_model} failed generation: HTTP {r.status_code}")
                            break

                    return False, f"HTTP {r.status_code}: {r.text[:400]}"

                except requests.exceptions.Timeout:
                    last_error = "SENTINELAI TIMEOUT: The AI provider did not respond within the expected time."
                    if attempt < max_retries:
                        time.sleep(base_delay)
                        base_delay *= 2
                        continue
                    log.warning(f"Model {self.active_model} timeout during generation")
                    break
                except requests.exceptions.ConnectionError:
                    return False, "OFFLINE: Cannot reach the AI provider. Check your internet connection."
                except Exception as e:
                    err_str = str(e)
                    if self.api_key and self.api_key in err_str:
                        err_str = err_str.replace(self.api_key, "[REDACTED]")
                    return False, f"Error: {err_str}"
                    
        return False, last_error or "All configured AI models are unavailable."
