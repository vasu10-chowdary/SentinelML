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
page._build()

page._chat_input.insert(0, "Speed Test")

# Override to capture times
original_send = page._send_message
original_recv = page._on_message_received

time_data = {}

def hooked_send():
    time_data["start"] = time.time()
    original_send()
    time_data["send_exit"] = time.time()

def hooked_recv(start_idx, reply):
    time_data["recv_start"] = time.time()
    original_recv(start_idx, reply)
    time_data["recv_exit"] = time.time()

page._send_message = hooked_send
page._on_message_received = hooked_recv

print("Testing GUI overhead...")
root.after(100, hooked_send)
root.after(1000, root.destroy)
root.mainloop()

before_provider = time_data["send_exit"] - time_data["start"]
gui_display_delay = time_data["recv_exit"] - time_data["recv_start"]
print(f"Time spent before provider request: {before_provider:.6f}s")
print(f"GUI display delay: {gui_display_delay:.6f}s")
