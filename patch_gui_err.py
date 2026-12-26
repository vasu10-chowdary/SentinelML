with open("gui/pages/sentinel_ai_page.py", "r", encoding="utf-8") as f:
    c = f.read()

# Make the error message user friendly and hide raw exceptions
c = c.replace(
    'self.after(0, self._on_message_received, thinking_start, f"I couldn\'t reach the configured AI backend.\\n\\nReason: {e}", current_req)',
    'self.after(0, self._on_message_received, thinking_start, "I couldn\'t reach the configured AI backend.\\n\\nAn unexpected network or configuration error occurred. Please check your connectivity.", current_req)'
)

with open("gui/pages/sentinel_ai_page.py", "w", encoding="utf-8") as f:
    f.write(c)

print("GUI error message sanitized.")
