import customtkinter as ctk
import tkinter as tk
import time
from gui.dashboard_3d import Dashboard3DCore

class GlassPanel(ctk.CTkFrame):
    def __init__(self, master, title, **kwargs):
        super().__init__(master, fg_color="#0d111a", border_width=1, border_color="#1a2b4c", corner_radius=8, **kwargs)
        self.title_lbl = ctk.CTkLabel(self, text=title, font=ctk.CTkFont(family="Consolas", size=12, weight="bold"), text_color="#00d4ff")
        self.title_lbl.pack(anchor="w", padx=10, pady=(5, 0))
        self.content = ctk.CTkFrame(self, fg_color="transparent")
        self.content.pack(fill="both", expand=True, padx=10, pady=5)

# Example replacement for dashboard.py
