with open("gui/pages/sentinel_ai_page.py", "r", encoding="utf-8") as f:
    c = f.read()

# Clean up any injected logging from earlier debugging
if "logging.getLogger('ai_debug')" in c:
    import re
    c = re.sub(r"[ \t]*import logging\n[ \t]*logging\.getLogger\('ai_debug'\)\.info\(f'Starting _process for text: \{text\}'\)\n", "", c)
    c = re.sub(r"[ \t]*logging\.getLogger\('ai_debug'\)\.info\(f'copilot\.ask returned: \{reply\}'\)\n", "", c)
    c = re.sub(r"[ \t]*logging\.getLogger\('ai_debug'\)\.info\('Scheduling _on_message_received'\)\n", "", c)
    c = re.sub(r"[ \t]*logging\.getLogger\('ai_debug'\)\.error\(f'Exception in _process: \{e\}'\)\n", "", c)
    c = re.sub(r"[ \t]*import logging\n[ \t]*logging\.getLogger\('ai_debug'\)\.info\(f'Executing _on_message_received with reply: \{reply\}'\)\n", "", c)

# Fix the lambda
c = c.replace("self.after(0, lambda: self._on_message_received(thinking_start, reply))", "self.after(0, self._on_message_received, thinking_start, reply)")
c = c.replace("self.after(0, lambda: self._on_message_received(thinking_start, f\"I couldn't reach the configured AI backend.\\n\\nReason: {e}\"))", "self.after(0, self._on_message_received, thinking_start, f\"I couldn't reach the configured AI backend.\\n\\nReason: {e}\")")

with open("gui/pages/sentinel_ai_page.py", "w", encoding="utf-8") as f:
    f.write(c)

print("SentinelAI GUI callback patched")
