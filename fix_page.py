def rewrite_sentinel_ai_page():
    with open("gui/pages/sentinel_ai_page.py", "r", encoding="utf-8") as f:
        content = f.read()

    old_check = """        elif copilot.status != "READY":
            self._append_message("SentinelAI", f"SentinelAI is not ready (Status: {copilot.status}). Please wait or check settings.")
            return"""
            
    new_check = """        elif copilot.status != "READY":
            detail = getattr(copilot, 'status_detail', '')
            if copilot.status == "MODEL_UNAVAILABLE":
                self._append_message("SentinelAI", f"SENTINELAI TEMPORARILY UNAVAILABLE\\n\\nThe configured AI model is currently experiencing high demand or is unavailable.\\nDetail: {detail}\\n\\nPlease try again shortly.")
            elif copilot.status == "OFFLINE":
                self._append_message("SentinelAI", f"SENTINELAI OFFLINE\\n\\nCannot reach the AI provider. Please check your internet connection or local model status.\\nDetail: {detail}")
            elif copilot.status == "AUTHENTICATION_ERROR":
                self._append_message("SentinelAI", f"AUTHENTICATION ERROR\\n\\nAPI Key is invalid or unauthorized.\\nDetail: {detail}")
            else:
                self._append_message("SentinelAI", f"SentinelAI is not ready (Status: {copilot.status}).\\nDetail: {detail}\\nPlease check settings.")
            return"""

    content = content.replace(old_check, new_check)
    
    with open("gui/pages/sentinel_ai_page.py", "w", encoding="utf-8") as f:
        f.write(content)
    print("Updated gui/pages/sentinel_ai_page.py")

rewrite_sentinel_ai_page()
