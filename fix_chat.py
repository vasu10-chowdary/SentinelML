with open('gui/pages/sentinel_ai_page.py', 'r', encoding='utf-8') as f:
    content = f.read()

# I will completely replace the _send_message and related UI updating functions
import re

start_idx = content.find('    def _send_message(self):')

new_methods = """    def _send_message(self):
        text = self._chat_input.get().strip()
        if not text:
            return
            
        self._chat_input.delete(0, 'end')
        self._append_message("User", text)
        
        if not hasattr(self._main_window, 'ai_copilot'):
            self._append_message("SentinelAI", "Error: SentinelAI is not initialized. Please restart the application.")
            return
            
        copilot = self._main_window.ai_copilot
        if copilot.status == "NOT_CONFIGURED":
            self._append_message("SentinelAI", "No AI language model is currently configured.\\n\\nPlease go to Settings -> SentinelAI Copilot to configure a local (Ollama) or cloud (Gemini) backend.")
            return
        elif copilot.status == "DISABLED":
            self._append_message("SentinelAI", "SentinelAI is disabled. Please enable it in Settings.")
            return
        elif copilot.status != "READY":
            self._append_message("SentinelAI", f"SentinelAI is not ready (Status: {copilot.status}). Please wait or check settings.")
            return
            
        self._send_btn.configure(state="disabled")
        self._chat_input.configure(state="disabled")
        
        # Display thinking placeholder
        self._chat_display.configure(state="normal")
        timestamp = datetime.datetime.now().strftime("%H:%M:%S")
        self._chat_display.insert("end", f"[{timestamp}] SentinelAI:\\n")
        thinking_start = self._chat_display.index("end - 1c")
        self._chat_display.insert("end", "Analyzing your request...\\n\\n")
        self._chat_display.see("end")
        self._chat_display.configure(state="disabled")
        
        def _process():
            try:
                # Fetch latest scan result from Dashboard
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
                    
                self.after(0, lambda: self._on_message_received(thinking_start, reply))
            except Exception as e:
                self.after(0, lambda: self._on_message_received(thinking_start, f"I couldn't reach the configured AI backend.\\n\\nReason: {e}"))
                
        import threading
        threading.Thread(target=_process, daemon=True, name="AIChatThread").start()

    def _on_message_received(self, start_idx: str, reply: str):
        self._chat_display.configure(state="normal")
        # Replace the 'Analyzing your request...' text
        self._chat_display.delete(start_idx, "end")
        self._chat_display.insert("end", f"{reply}\\n\\n")
        self._chat_display.see("end")
        self._chat_display.configure(state="disabled")
        
        self._send_btn.configure(state="normal")
        self._chat_input.configure(state="normal")
        self._chat_input.focus_set()
"""

# Replace from _send_message to the end of the file
content = content[:start_idx] + new_methods

with open('gui/pages/sentinel_ai_page.py', 'w', encoding='utf-8') as f:
    f.write(content)
print("Updated sentinel_ai_page.py with robust chat handling.")
