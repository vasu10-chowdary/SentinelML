with open("gui/pages/sentinel_ai_page.py", "r", encoding="utf-8") as f:
    content = f.read()

# Remove the broken replacements
content = content.replace("""        
        # Auto-trigger for diagnostic
        self.after(2000, lambda: self._run_query("Hello SentinelAI. Reply with exactly: AI_TEST_OK"))""", "")

with open("gui/pages/sentinel_ai_page.py", "w", encoding="utf-8") as f:
    f.write(content)
