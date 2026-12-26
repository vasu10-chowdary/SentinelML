import codecs

with open("gui/pages/scan_visualizer.py", "r", encoding="utf-8") as f:
    content = f.read()

# Let's fix the on_complete method completely.
old_on_complete = content[content.find("    def on_complete"):content.find("    def draw_3d_shield")]

new_on_complete = """    def on_complete(self, threat_level, probability, scan_result, error=None):
        self.set_stage("SECURITY_DECISION")
        self.stat_vars["FEATURES EXTRACTED"].set("19 Extracted")
        self.scan_state_str = scan_result.state.value.upper() if scan_result else "ERROR"
        
        # Hide learn & edu frame, show result
        self.edu_frame.grid_remove()
        self.learn_frame.grid_remove()
        self.stats_frame.grid_remove()
        self.stages_frame.grid_remove()
        
        self.result_frame.grid(row=1, column=0, rowspan=4, sticky="nsew", pady=(0, 20))
        # Clear old widgets in result frame
        for widget in self.result_frame.winfo_children():
            widget.destroy()
            
        if error:
            self.result_frame.configure(border_color=C["orange"], fg_color=C["panel"])
            ctk.CTkLabel(self.result_frame, text="SCAN ERROR", font=ctk.CTkFont(size=22, weight="bold"), text_color=C["orange"]).pack(pady=(30, 10))
            ctk.CTkLabel(self.result_frame, text=error, font=ctk.CTkFont(size=13), wraplength=300).pack(pady=(0, 30), padx=20)
            ctk.CTkButton(self.result_frame, text="Close & Return", command=self.close, fg_color=C["bg"]).pack(pady=20)
            return
            
        # Determine exact state
        is_threat = (threat_level in ("THREAT DETECTED", "CRITICAL"))
        is_warning = (threat_level == "WARNING")
        
        if is_threat:
            title_text = "CRITICAL THREAT"
            color = C["red"]
            action_title = "IMMEDIATE ACTION"
        elif is_warning:
            title_text = "WARNING"
            color = C["yellow"]
            action_title = "WHAT TO DO NOW"
        else:
            title_text = "SYSTEM SAFE"
            color = C["green"]
            action_title = "SECURITY RECOMMENDATIONS"
            
        self.result_frame.configure(border_color=color, border_width=1, fg_color=C["panel"])
        
        # Title
        ctk.CTkLabel(self.result_frame, text=title_text, font=ctk.CTkFont(size=24, weight="bold"), text_color=color).pack(pady=(25, 5))
        
        # Probability & Indicators
        if getattr(scan_result, 'ml_executed', False):
            prob_frame = ctk.CTkFrame(self.result_frame, fg_color="transparent")
            prob_frame.pack(fill="x", padx=20, pady=10)
            ctk.CTkLabel(prob_frame, text="ML PROBABILITY", font=ctk.CTkFont(size=11, weight="bold"), text_color=C["muted"]).pack(anchor="w")
            ctk.CTkLabel(prob_frame, text=f"{probability:.4f}", font=ctk.CTkFont(size=18, weight="bold"), text_color=C["white"]).pack(anchor="w")
            
        if is_threat or is_warning:
            beh_frame = ctk.CTkFrame(self.result_frame, fg_color="transparent")
            beh_frame.pack(fill="x", padx=20, pady=5)
            ctk.CTkLabel(beh_frame, text="DETECTED BEHAVIOR" if is_warning else "BEHAVIORAL INDICATORS", font=ctk.CTkFont(size=11, weight="bold"), text_color=C["muted"]).pack(anchor="w")
            
            susp_count = len(getattr(scan_result, 'suspicious_files', []))
            beh_text = f"Analyzed {getattr(scan_result, 'processes_analyzed', 0)} processes and {getattr(scan_result, 'files_inspected', 0)} files.\n"
            if susp_count > 0:
                beh_text += f"Found {susp_count} suspicious behavioral indicators."
            else:
                beh_text += "Anomalous system activity detected by the Random Forest model."
            ctk.CTkLabel(beh_frame, text=beh_text, font=ctk.CTkFont(size=13), text_color=C["white"], justify="left", wraplength=280).pack(anchor="w", pady=(5,0))
            
        # Action section
        act_frame = ctk.CTkFrame(self.result_frame, fg_color="transparent")
        act_frame.pack(fill="x", padx=20, pady=(15, 10))
        ctk.CTkLabel(act_frame, text=action_title, font=ctk.CTkFont(size=11, weight="bold"), text_color=C["muted"]).pack(anchor="w")
        
        if not (is_threat or is_warning):
            act_text = "• Keep systems updated\\n• Maintain backups\\n• Avoid suspicious files/links\\n• Continue periodic scans"
        else:
            act_text = "• Review suspicious processes\\n• Review recently modified files\\n• Investigate suspicious PowerShell activity\\n• Disconnect from the network if active ransomware behavior is suspected\\n• Preserve evidence"
            
        ctk.CTkLabel(act_frame, text=act_text.replace('\\n', '\n'), font=ctk.CTkFont(size=13), text_color=C["white"], justify="left", wraplength=280).pack(anchor="w", pady=(5,0))
        
        # Buttons
        btn_frame = ctk.CTkFrame(self.result_frame, fg_color="transparent")
        btn_frame.pack(fill="x", padx=20, pady=15)
        
        if is_threat or is_warning:
            ctk.CTkButton(btn_frame, text="Call Cyber Crime Helpline: 1930", font=ctk.CTkFont(weight="bold"), fg_color=C["red"], hover_color="#aa0000").pack(fill="x", pady=5)
            ctk.CTkButton(btn_frame, text="Official Reporting Portal", command=lambda: webbrowser.open("https://www.cybercrime.gov.in/"), fg_color=C["bg"]).pack(fill="x", pady=5)
            
            # Generate Incident Report
            if hasattr(self.master, "_generate_incident_report"):
                ctk.CTkButton(btn_frame, text="Generate Incident Report", command=self.master._generate_incident_report, fg_color=C["accent"], text_color="#000").pack(fill="x", pady=5)
                
        ctk.CTkButton(btn_frame, text="Close & Return", command=self.close, fg_color=C["panel"], border_width=1, border_color=C["border"]).pack(fill="x", pady=(15, 5))

"""

content = content.replace(old_on_complete, new_on_complete)

with open("gui/pages/scan_visualizer.py", "w", encoding="utf-8") as f:
    f.write(content)

print("on_complete patched")
