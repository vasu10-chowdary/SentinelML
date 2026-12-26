with open("gui/pages/architecture.py", "w", encoding="utf-8") as f:
    f.write("""\"\"\"
SentinelML V2 - Architecture Visualization Page
\"\"\"

import math
import time
import customtkinter as ctk
from tkinter import Canvas
from constants import COLOURS as C

class ArchitecturePage(ctk.CTkFrame):
    def __init__(self, master, config: dict, **kwargs):
        super().__init__(master, fg_color=C["bg"], **kwargs)
        self.grid_columnconfigure(0, weight=1)
        self.grid_columnconfigure(1, weight=0)
        self.grid_rowconfigure(1, weight=1)

        # Header
        header = ctk.CTkFrame(self, fg_color="transparent")
        header.grid(row=0, column=0, columnspan=2, sticky="ew", padx=32, pady=(28, 10))
        
        ctk.CTkLabel(
            header,
            text="System Architecture",
            font=ctk.CTkFont(size=26, weight="bold"),
            text_color=C["white"],
        ).pack(side="left")
        
        ctk.CTkLabel(
            header,
            text="Interactive 3D Data Flow & ML Pipeline",
            font=ctk.CTkFont(size=13),
            text_color=C["muted"],
        ).pack(side="left", padx=(14, 0), pady=(6, 0))

        # Main Canvas Area
        self.canvas_frame = ctk.CTkFrame(self, fg_color=C["panel"], corner_radius=12, border_width=1, border_color=C["border"])
        self.canvas_frame.grid(row=1, column=0, sticky="nsew", padx=(32, 16), pady=(0, 24))
        
        self.canvas = Canvas(self.canvas_frame, bg="#050810", highlightthickness=0)
        self.canvas.pack(fill="both", expand=True, padx=2, pady=2)

        # Sidebar with 19 Features
        sidebar = ctk.CTkFrame(self, fg_color=C["panel"], corner_radius=12, border_width=1, border_color=C["border"], width=280)
        sidebar.grid(row=1, column=1, sticky="ns", padx=(0, 32), pady=(0, 24))
        sidebar.grid_propagate(False)

        ctk.CTkLabel(sidebar, text="Behavioral Features (19)", font=ctk.CTkFont(size=14, weight="bold"), text_color=C["white"]).pack(pady=(16, 8))
        
        features_scroll = ctk.CTkScrollableFrame(sidebar, fg_color="transparent")
        features_scroll.pack(fill="both", expand=True, padx=10, pady=(0, 10))
        
        features = [
            "total_processes", "suspicious_process_count", "avg_entropy", "max_entropy",
            "high_entropy_region_count", "malfind_injection_count", "crypto_dll_count",
            "cmd_vssadmin_count", "network_connection_count", "unique_external_ips",
            "file_handle_count", "registry_handle_count", "orphan_process_count",
            "powershell_process_count", "unsigned_module_count", "suspicious_mutex_count",
            "abnormal_privilege_count", "suspicious_thread_count", "defender_tampering_count"
        ]
        
        for i, f in enumerate(features):
            lbl = ctk.CTkLabel(features_scroll, text=f"[{i}] {f}", font=ctk.CTkFont(size=11), text_color=C["muted"], anchor="w")
            lbl.pack(fill="x", pady=2)

        self.start_time = time.time()
        self.running = True
        self.after(100, self._animate_architecture)

    def destroy(self):
        self.running = False
        super().destroy()

    def _animate_architecture(self):
        if not self.running:
            return
            
        self.canvas.delete("all")
        w = self.canvas.winfo_width()
        h = self.canvas.winfo_height()
        
        if w < 100 or h < 100:
            self.after(30, self._animate_architecture)
            return

        cx, cy = w // 2, h // 2
        elapsed = time.time() - self.start_time
        
        # 3D Tilt calculations
        rot_y = math.sin(elapsed * 0.2) * 0.2
        rot_x = -0.3 + math.sin(elapsed * 0.1) * 0.1
        
        nodes = [
            {"id": "user", "name": "USER INTERFACE", "color": "#00d4ff", "y": -220, "z": 0},
            {"id": "scanner", "name": "SCAN ENGINE (FILES / PROCESSES)", "color": "#00ff88", "y": -110, "z": 0},
            {"id": "guard", "name": "BACKGROUND GUARD", "color": "#ffaa00", "y": -110, "z": -150},
            {"id": "features", "name": "19 FEATURE EXTRACTOR", "color": "#00d4ff", "y": 0, "z": 0},
            {"id": "scaler", "name": "STANDARD SCALER", "color": "#00d4ff", "y": 80, "z": 0},
            {"id": "ml", "name": "RANDOM FOREST CLASSIFIER", "color": "#ff3366", "y": 160, "z": 0},
            {"id": "ai", "name": "SENTINELAI COPILOT", "color": "#b800ff", "y": 260, "z": 0},
        ]
        
        links = [
            ("user", "scanner"), ("guard", "features"), ("scanner", "features"),
            ("features", "scaler"), ("scaler", "ml"), ("ml", "ai"), ("ml", "user")
        ]
        
        # Project function
        def project(px, py, pz):
            # Rotate Y
            c, s = math.cos(rot_y), math.sin(rot_y)
            rx, rz = px*c - pz*s, px*s + pz*c
            ry = py
            # Rotate X
            c, s = math.cos(rot_x), math.sin(rot_x)
            ry, rz = ry*c - rz*s, ry*s + rz*c
            # Project
            z = rz - 800
            f = 800 / z if z < -1 else 1
            return cx + rx*f, cy + ry*f
            
        node_pos = {}
        for n in nodes:
            px, py = project(0, n["y"], n["z"])
            node_pos[n["id"]] = (px, py, n)
            
        # Draw Links
        for l1, l2 in links:
            if l1 in node_pos and l2 in node_pos:
                x1, y1, _ = node_pos[l1]
                x2, y2, _ = node_pos[l2]
                self.canvas.create_line(x1, y1, x2, y2, fill="#1c2c40", width=2, dash=(4, 4))
                
                # Draw particles moving along the line
                t = (elapsed * 1.5 + hash(l1+l2)) % 1.0
                px = x1 + (x2 - x1) * t
                py = y1 + (y2 - y1) * t
                self.canvas.create_oval(px-3, py-3, px+3, py+3, fill="#00d4ff", outline="")

        # Draw Nodes
        for id, (px, py, n) in node_pos.items():
            # Card bounds
            cw, ch = 160, 40
            self.canvas.create_polygon(
                px-cw/2, py-ch/2, px+cw/2, py-ch/2, px+cw/2, py+ch/2, px-cw/2, py+ch/2,
                fill="#0a0f18", outline=n["color"], width=2
            )
            self.canvas.create_text(px, py, text=n["name"], font=("Arial", 10, "bold"), fill=n["color"])

        self.after(30, self._animate_architecture)
""")
print("3D Architecture page updated!")
