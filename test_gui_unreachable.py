import customtkinter as ctk
import time
import logging
import sys
from gui.pages.sentinel_ai_page import SentinelAIPage
import config as cfg
from ai.sentinel_ai import SentinelAI

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s - %(message)s", handlers=[logging.StreamHandler(sys.stdout)])

root = ctk.CTk()
class FakeMain:
    def __init__(self):
        config_data = cfg.load()
        self.ai_copilot = SentinelAI(config_data.get("ai", {}))
        self.ai_copilot.initialize()
        # DELIBERATELY BREAK THE NETWORK URL TO SIMULATE HANG/UNREACHABLE
        if getattr(self.ai_copilot, "provider", None):
            self.ai_copilot.provider.url = "https://10.255.255.1/blackhole"
            self.ai_copilot.provider.base = "https://10.255.255.1"
        self._pages = {}

page = SentinelAIPage(root, config={})
page._main_window = FakeMain()
page._build()

page._chat_input.insert(0, "Test Unreachable")

def do_send():
    print("Clicking SEND...")
    page._send_message()

def check_chat():
    text = page._chat_display.get("1.0", "end")
    print("=== FINAL CHAT CONTENT ===")
    print(text)
    print("==========================")
    root.destroy()

root.after(500, do_send)
root.after(20000, check_chat) # Check after 20 seconds
root.mainloop()
