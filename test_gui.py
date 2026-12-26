import customtkinter as ctk
import time
from gui.pages.sentinel_ai_page import SentinelAIPage
from unittest.mock import Mock

root = ctk.CTk()
class FakeMain:
    def __init__(self):
        self.ai_copilot = Mock()
        self.ai_copilot.status = "READY"
        self.ai_copilot.ask.return_value = "AI_TEST_OK"
        self._pages = {}

page = SentinelAIPage(root, config={})
page._main_window = FakeMain()

# Force build
page._build()
page._chat_input.insert(0, "Hello SentinelAI. Reply with exactly: AI_TEST_OK")
page._send_message()

def check_chat():
    text = page._chat_display.get("1.0", "end")
    print("CHAT CONTENT:")
    print(text)
    root.destroy()

root.after(1000, check_chat)
root.mainloop()
