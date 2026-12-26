import os

with open('gui/pages/architecture.py', 'r', encoding='utf-8') as f:
    content = f.read()

old_arch = """        layers = [
            {"name": "USER INTERFACE", "color": "#00d4ff", "y_offset": -120},
            {"name": "CORE ORCHESTRATION", "color": "#00ff88", "y_offset": -40},
            {"name": "FEATURE EXTRACTION", "color": "#ffb800", "y_offset": 40},
            {"name": "ML RANDOM FOREST", "color": "#ff3366", "y_offset": 120},
        ]
        
        for layer in layers:
            self._draw_iso_card(cx, cy + layer["y_offset"], 250, 60, layer["color"], layer["name"])
            
        # Draw connecting lines
        self.canvas.create_line(cx, cy - 120 + 30, cx, cy - 40 - 30, fill="#30363d", width=2, dash=(4, 4))
        self.canvas.create_line(cx, cy - 40 + 30, cx, cy + 40 - 30, fill="#30363d", width=2, dash=(4, 4))
        self.canvas.create_line(cx, cy + 40 + 30, cx, cy + 120 - 30, fill="#30363d", width=2, dash=(4, 4))"""

new_arch = """        layers = [
            {"name": "GUI & NOTIFICATIONS", "color": "#00d4ff", "y_offset": -160},
            {"name": "FILE & PROCESS SCANNER", "color": "#00ff88", "y_offset": -80},
            {"name": "19 FEATURE EXTRACTION", "color": "#ffb800", "y_offset": 0},
            {"name": "RANDOM FOREST CLASSIFIER", "color": "#ff3366", "y_offset": 80},
            {"name": "SENTINELAI COPILOT", "color": "#b800ff", "y_offset": 160},
        ]
        
        for layer in layers:
            self._draw_iso_card(cx, cy + layer["y_offset"], 250, 60, layer["color"], layer["name"])
            
        # Draw connecting lines
        for i in range(len(layers)-1):
            y1 = cy + layers[i]["y_offset"] + 30
            y2 = cy + layers[i+1]["y_offset"] - 30
            self.canvas.create_line(cx, y1, cx, y2, fill="#30363d", width=2, dash=(4, 4))"""

content = content.replace(old_arch, new_arch)

with open('gui/pages/architecture.py', 'w', encoding='utf-8') as f:
    f.write(content)
