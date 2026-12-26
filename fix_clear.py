with open('gui/pages/sentinel_ai_page.py', 'r', encoding='utf-8') as f:
    content = f.read()

old_clear = """    def _clear_chat(self):
        self._chat_display.configure(state="normal")"""
        
new_clear = """    def _clear_chat(self):
        if hasattr(self._main_window, 'ai_copilot'):
            self._main_window.ai_copilot.clear_history()
        self._chat_display.configure(state="normal")"""
        
content = content.replace(old_clear, new_clear)

with open('gui/pages/sentinel_ai_page.py', 'w', encoding='utf-8') as f:
    f.write(content)
print("Updated sentinel_ai_page.py clear method")
