with open('gui/pages/sentinel_ai_page.py', 'r', encoding='utf-8') as f:
    content = f.read()

old_insert = 'self._chat_display.insert("end", f"[{timestamp}] SentinelAI:\\n")'
new_insert = 'self._chat_display.insert("end", f"[{timestamp}] SentinelAI:\\n")'

old_replace = 'self._chat_display.insert("end", f"{reply}\\n\\n")'
new_replace = 'self._chat_display.insert("end", f"{reply}\\n\\n")'

# It is already inserting a newline after "SentinelAI:\n" so the problem is that `_on_message_received` deletes the `\n` because it deletes from `thinking_start` which might be before the `\n`.
# Wait, `thinking_start = self._chat_display.index("end - 1c")` happens BEFORE `self._chat_display.insert("end", "Analyzing...")`.

# I will just rewrite _on_message_received to be totally bulletproof:
old_recv = """    def _on_message_received(self, start_idx: str, reply: str):
        self._chat_display.configure(state="normal")
        # Replace the 'Analyzing your request...' text
        self._chat_display.delete(start_idx, "end")
        self._chat_display.insert("end", f"{reply}\\n\\n")
        self._chat_display.see("end")
        self._chat_display.configure(state="disabled")"""
        
new_recv = """    def _on_message_received(self, start_idx: str, reply: str):
        self._chat_display.configure(state="normal")
        # Replace the 'Analyzing your request...' text
        self._chat_display.delete(start_idx, "end")
        # Add a newline explicitly just in case it was swallowed
        self._chat_display.insert("end", f"\\n{reply}\\n\\n")
        self._chat_display.see("end")
        self._chat_display.configure(state="disabled")"""

content = content.replace(old_recv, new_recv)

with open('gui/pages/sentinel_ai_page.py', 'w', encoding='utf-8') as f:
    f.write(content)
print("Updated newline logic")
