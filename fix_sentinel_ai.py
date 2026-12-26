def rewrite_sentinel_ai():
    with open("ai/sentinel_ai.py", "r", encoding="utf-8") as f:
        content = f.read()

    # We need to replace the initialize logic.
    old_init = """    def initialize(self) -> None:
        self.status = "INITIALIZING"
        # Accept both 'enabled' (new) and 'enable_ai' (legacy) keys
        enabled = self.config.get("enabled", self.config.get("enable_ai", False))
        if not enabled:
            self.status = "DISABLED"
            return

        # Accept both 'backend' (new) and 'ai_backend' (legacy)
        backend = self.config.get("backend", self.config.get("ai_backend", "auto"))

        import sys
        if "--demo" in sys.argv:
            self.provider = DemoProvider()
            self.status = "READY"
            log.info("SentinelAI initialized with Simulated Demo Provider")
            return
            
        if backend in ("auto", "gemini"):
            api_key = self.config.get("gemini_api_key", "")
            if api_key:
                prov = GeminiProvider(api_key)
                if prov.is_available():
                    self.provider = prov
                    self.status = "READY"
                    log.info("SentinelAI initialized with Cloud (Gemini)")
                    return
        
        if backend in ("auto", "ollama"):
            prov = OllamaProvider()
            if prov.is_available():
                self.provider = prov
                self.status = "READY"
                log.info("SentinelAI initialized with Local (Ollama)")
                return
                
        self.status = "NOT_CONFIGURED"
        self.history = []
        log.warning("SentinelAI enabled but no backend available.")"""

    new_init = """    def initialize(self) -> None:
        self.status = "INITIALIZING"
        self.status_detail = ""
        enabled = self.config.get("enabled", self.config.get("enable_ai", False))
        if not enabled:
            self.status = "DISABLED"
            return

        backend = self.config.get("backend", self.config.get("ai_backend", "auto"))

        import sys
        if "--demo" in sys.argv:
            self.provider = DemoProvider()
            self.status = "READY"
            log.info("SentinelAI initialized with Simulated Demo Provider")
            return
            
        prov = None
        if backend in ("auto", "gemini"):
            api_key = self.config.get("gemini_api_key", "")
            if api_key:
                prov = GeminiProvider(api_key)
        elif backend == "ollama":
            prov = OllamaProvider()
            
        if prov:
            status_code, msg = prov.is_available()
            self.status = status_code
            self.status_detail = msg
            if status_code == "READY":
                self.provider = prov
                log.info(f"SentinelAI initialized with {prov.get_name()}")
            else:
                self.provider = prov  # Keep it so we know which one failed
                log.warning(f"SentinelAI init failed: {status_code} - {msg}")
            return
                
        self.status = "NOT_CONFIGURED"
        self.status_detail = "No backend configured."
        self.history = []
        log.warning("SentinelAI enabled but no backend available.")"""

    content = content.replace(old_init, new_init)

    # Now replace explain_scan to use fallback
    old_explain = """            success, response = self.provider.generate(prompt, self.system_prompt)
            if success:
                return response
            else:
                return f"AI Analysis failed: {response}"
        except Exception as e:
            return f"Error communicating with AI: {e}\""""

    new_explain = """            success, response = self.provider.generate(prompt, self.system_prompt)
            if success:
                return response
            else:
                return self._generate_fallback_summary(scan_result, response)
        except Exception as e:
            return self._generate_fallback_summary(scan_result, str(e))
            
    def _generate_fallback_summary(self, scan_result, error_msg: str) -> str:
        \"\"\"Deterministic fallback summary when generative AI is unavailable.\"\"\"
        state = scan_result.state.value
        threat = getattr(scan_result, 'threat_level', 'Unknown')
        prob = getattr(scan_result, 'ml_probability', 0.0)
        
        fallback = (
            "SENTINELAI TEMPORARILY UNAVAILABLE\\n\\n"
            f"AI analysis could not be generated because the configured language model is unreachable or overloaded.\\n"
            f"Reason: {error_msg}\\n\\n"
            "--- SENTINELML RESULT SUMMARY ---\\n\\n"
            f"Your SentinelML result remains: {threat} ({state})\\n"
        )
        if getattr(scan_result, 'ml_executed', False):
            fallback += f"Malicious Probability: {prob:.2f}\\n\\n"
            if threat == "THREAT DETECTED":
                fallback += "SentinelML classified this scan as a THREAT because the malicious probability exceeded the high-confidence threshold. Immediate defensive action is required.\\n"
            elif threat == "WARNING":
                fallback += "SentinelML classified this scan as a WARNING because the malicious probability was elevated above normal bounds but below the high-confidence threat threshold. Review system activity.\\n"
            else:
                fallback += "SentinelML classified this scan as SAFE because the behavioral probability was within normal bounds.\\n"
        else:
            fallback += "Machine learning analysis was not executed for this scan.\\n"
            
        fallback += "\\nYou can still view details in the Threat Log or generate an incident report.\\n"
        return fallback"""

    content = content.replace(old_explain, new_explain)

    # Now replace ask() slightly
    old_ask = """        success, response = self.provider.generate(prompt, self.system_prompt)
        if success:
            self.history.append(("SentinelAI", response))
            return response
        return f"AI Request failed: {response}\""""

    new_ask = """        success, response = self.provider.generate(prompt, self.system_prompt)
        if success:
            self.history.append(("SentinelAI", response))
            return response
        return f"SENTINELAI TEMPORARILY UNAVAILABLE\\n\\nThe AI model is temporarily unavailable due to provider capacity or connectivity issues.\\n\\nReason: {response}\\n\\nYour SentinelML detection result is unaffected.\""""
        
    content = content.replace(old_ask, new_ask)

    with open("ai/sentinel_ai.py", "w", encoding="utf-8") as f:
        f.write(content)
    print("Updated ai/sentinel_ai.py")

rewrite_sentinel_ai()
