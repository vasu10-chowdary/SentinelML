with open("gui/pages/sentinel_ai_page.py", "r", encoding="utf-8") as f:
    c = f.read()

# Modify _send_message to include the request tracking and timeout monitor
new_process_code = """
        self._request_id = getattr(self, "_request_id", 0) + 1
        current_req = self._request_id
        
        def _process():
            try:
                scan_res = None
                if "dashboard" in self._main_window._pages:
                    scan_res = self._main_window._pages["dashboard"]._last_scan_result
                
                if text == "ANALYZE LATEST SCAN":
                    if not scan_res:
                        reply = "No recent scan is available to analyze. Please run a scan first."
                    else:
                        reply = copilot.explain_scan(scan_res)
                elif text == "EXPLAIN RESULT":
                    if not scan_res:
                        reply = "No result to explain. Please run a scan first."
                    else:
                        reply = copilot.explain_scan(scan_res)
                elif text == "INCIDENT SUMMARY":
                    if not scan_res:
                        reply = "No incident to summarize. Please run a scan first."
                    else:
                        reply = copilot.ask("Generate a structured INCIDENT SUMMARY for this scan.", scan_res)
                else:
                    reply = copilot.ask(text, scan_res)
                
                if not reply or not str(reply).strip():
                    reply = "SENTINELAI RETURNED AN EMPTY RESPONSE."
                    
                self.after(0, self._on_message_received, thinking_start, reply, current_req)
            except Exception as e:
                self.after(0, self._on_message_received, thinking_start, f"I couldn't reach the configured AI backend.\\n\\nReason: {e}", current_req)
                
        def _timeout_monitor():
            import time
            time.sleep(15)
            # Dispatch the timeout message to the main thread
            timeout_msg = "SENTINELAI NETWORK TIMEOUT\\n\\nThe AI service could not be reached within 15 seconds. Please check your internet connection and try again."
            self.after(0, self._on_message_received, thinking_start, timeout_msg, current_req)

        import threading
        threading.Thread(target=_process, daemon=True, name=f"AIChatThread_{current_req}").start()
        threading.Thread(target=_timeout_monitor, daemon=True, name=f"AITimeoutThread_{current_req}").start()

    def _on_message_received(self, start_idx: str, reply: str, req_id: int = -1):
        if req_id != -1 and req_id != getattr(self, "_request_id", -1):
            return  # Ignore stale or already-processed request
            
        # Mark as processed by advancing the ID so the monitor/worker doesn't overwrite
        if req_id != -1:
            self._request_id += 1
"""

# We must replace the old _process and _on_message_received
# Let's find def _process(): and replace from there to the end of _on_message_received

import re
pattern = re.compile(r"def _process\(\):.*def _on_message_received\(self, start_idx: str, reply: str\):", re.DOTALL)
c = pattern.sub(new_process_code.strip() + "\n        ", c)

with open("gui/pages/sentinel_ai_page.py", "w", encoding="utf-8") as f:
    f.write(c)
print("Updated sentinel_ai_page.py")
