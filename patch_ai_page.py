import os

filepath = "gui/pages/sentinel_ai_page.py"
with open(filepath, "r", encoding="utf-8") as f:
    content = f.read()

# Add logging to the exception block
old_except = """            except Exception as e:
                self.after(0, self._on_message_received, thinking_start, "I couldn't reach the configured AI backend.\\n\\nAn unexpected network or configuration error occurred. Please check your connectivity.", current_req)"""

new_except = """            except Exception as e:
                import logging
                logging.getLogger("sentinel.gui").error("AI Thread crash: %s", e, exc_info=True)
                self.after(0, self._on_message_received, thinking_start, "I couldn't reach the configured AI backend.\\n\\nAn unexpected network or configuration error occurred. Please check your connectivity.", current_req)"""

if old_except in content:
    content = content.replace(old_except, new_except)
    print("Replaced except block")
else:
    print("Could not find except block!")

# Add auto-trigger
init_hook = """        self.after(50, self._animate_ai_core)
        
        # Auto-trigger for diagnostic
        self.after(2000, lambda: self._run_query("Hello SentinelAI. Reply with exactly: AI_TEST_OK"))"""

if "self.after(50, self._animate_ai_core)" in content and "Auto-trigger" not in content:
    content = content.replace("self.after(50, self._animate_ai_core)", init_hook)
    print("Added auto-trigger")

with open(filepath, "w", encoding="utf-8") as f:
    f.write(content)
