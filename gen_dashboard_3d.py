import tkinter as tk
import math
import time
import random

class Dashboard3DCore(tk.Canvas):
    def __init__(self, master, width=400, height=350, **kwargs):
        kwargs["bg"] = "#090c15"
        kwargs["highlightthickness"] = 0
        super().__init__(master, width=width, height=height, **kwargs)
        
        self.state = "IDLE"
        self.risk_score = 0.0
        self.start_time = time.time()
        
        # Geometry
        self.shield_points = []
        radius = 120
        for i in range(6):
            a = math.radians(60 * i + 30)
            self.shield_points.append({"x": math.cos(a)*radius, "y": math.sin(a)*radius, "z": 0})
            
        self.particles = []
        self.rings = []
        self.running = True
        self.after(20, self._animate)

    def set_state(self, state, risk_score=0.0):
        self.state = state
        self.risk_score = risk_score
        
        if state == "SCANNING":
            self.rings.append({"radius": 20, "life": 1.0, "color": "#00d4ff"})
        elif state == "THREAT DETECTED":
            for _ in range(15):
                a = random.uniform(0, math.pi*2)
                s = random.uniform(3, 7)
                self.particles.append({
                    "x": 0, "y": 0,
                    "vx": math.cos(a)*s, "vy": math.sin(a)*s,
                    "life": 1.0, "color": "#ff2a2a"
                })

    def destroy(self):
        self.running = False
        super().destroy()

    def _animate(self):
        if not self.running:
            return
            
        try:
            self.delete("all")
            w = self.winfo_width() or 400
            h = self.winfo_height() or 350
            cx, cy = w/2, h/2
            
            now = time.time()
            elapsed = now - self.start_time
            
            # Map state to visuals
            if self.state == "IDLE":
                color = "#00d4ff"
                color_hex = "#00d4ff"
                outline_width = 2
                rot_y = elapsed * 0.4
                rot_x = math.sin(elapsed * 0.3) * 0.15
            elif self.state == "SCANNING":
                color = "#00ffcc"
                color_hex = "#00ffcc"
                outline_width = 3
                rot_y = elapsed * 2.5
                rot_x = math.sin(elapsed) * 0.2
                
                # Radar sweep
                sweep_angle = (elapsed * 3) % (math.pi * 2)
                sx = cx + math.cos(sweep_angle) * 160
                sy = cy + math.sin(sweep_angle) * 160
                self.create_line(cx, cy, sx, sy, fill="#006488", dash=(2, 4))
                
                # Outer ring
                r = 150 + math.sin(elapsed*4)*5
                self.create_oval(cx-r, cy-r, cx+r, cy+r, outline="#004466", dash=(4, 8))
                
            elif self.state == "SAFE":
                color = "#00ff88"
                color_hex = "#00ff88"
                outline_width = 2
                rot_y = elapsed * 0.4
                rot_x = 0
            elif self.state in ("WARNING", "THREAT DETECTED"):
                color_hex = "#ff8800" if self.state == "WARNING" else "#ff2a2a"
                color = color_hex
                outline_width = 4 + math.sin(elapsed*15)*2
                rot_y = elapsed * 3.5
                rot_x = math.sin(elapsed*10) * 0.3
                
                # Danger pulse ring
                pr = 140 + (elapsed * 50) % 60
                alpha = max(0, 1.0 - (pr-140)/60)
                if alpha > 0.1:
                    self.create_oval(cx-pr, cy-pr, cx+pr, cy+pr, outline=color, width=int(2*alpha))
            else:
                color = "#666666"
                color_hex = "#666666"
                outline_width = 2
                rot_y = elapsed * 0.1
                rot_x = 0
                
            # Draw Shield Core Projection
            proj = []
            for p in self.shield_points:
                c_y, s_y = math.cos(rot_y), math.sin(rot_y)
                rx, rz = p["x"]*c_y - p["z"]*s_y, p["x"]*s_y + p["z"]*c_y
                ry = p["y"]
                
                c_x, s_x = math.cos(rot_x), math.sin(rot_x)
                ry, rz = ry*c_x - rz*s_x, ry*s_x + rz*c_x
                
                z = rz - 400
                f = 400 / z if z < -1 else 1
                proj.extend([cx + rx*f, cy + ry*f])
                
            if len(proj) == 12:
                # Outer polygon
                self.create_polygon(proj, fill="", outline=color, width=int(outline_width))
                
                # Layered depth rings inside
                for scale in [0.7, 0.4]:
                    inner = []
                    for i in range(0, len(proj), 2):
                        inner.extend([cx + (proj[i]-cx)*scale, cy + (proj[i+1]-cy)*scale])
                    self.create_polygon(inner, fill="", outline=color, width=1, dash=(2, 4))
                
                # Connectors
                for i in range(0, len(proj), 2):
                    self.create_line(cx, cy, proj[i], proj[i+1], fill=color, dash=(1, 5))
                    
            # Draw rings
            new_rings = []
            for ring in self.rings:
                r = ring["radius"]
                ring["radius"] += 4
                ring["life"] -= 0.05
                if ring["life"] > 0:
                    self.create_oval(cx-r, cy-r, cx+r, cy+r, outline=ring["color"], width=int(ring["life"]*3))
                    new_rings.append(ring)
            self.rings = new_rings
            
            # Draw particles
            new_particles = []
            for p in self.particles:
                p["x"] += p["vx"]
                p["y"] += p["vy"]
                p["life"] -= 0.03
                if p["life"] > 0:
                    px, py = cx + p["x"], cy + p["y"]
                    self.create_oval(px-2, py-2, px+2, py+2, fill=p["color"], outline="")
                    new_particles.append(p)
            self.particles = new_particles

            # Center text block (SOC style)
            self.create_text(cx, cy - 10, text=self.state, font=("Consolas", 14, "bold"), fill=color)
            if self.state in ("WARNING", "THREAT DETECTED"):
                self.create_text(cx, cy + 15, text=f"RISK: {self.risk_score*100:.1f}%", font=("Consolas", 12), fill=color)
            else:
                self.create_text(cx, cy + 15, text="CORE ONLINE", font=("Consolas", 10), fill="#006488")
                
            # Draw crosshairs
            self.create_line(cx-180, cy, cx-160, cy, fill="#006488")
            self.create_line(cx+160, cy, cx+180, cy, fill="#006488")
            self.create_line(cx, cy-180, cx, cy-160, fill="#006488")
            self.create_line(cx, cy+160, cx, cy+180, fill="#006488")

        except Exception:
            pass
            
        self.after(30, self._animate)
