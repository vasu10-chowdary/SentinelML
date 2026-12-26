with open("ai/sentinel_ai.py", "r", encoding="utf-8", errors="ignore") as f:
    content = f.read()

old_ask = """    def ask(self, question: str, scan_result=None) -> str:
        if not self.provider or self.status != "READY":
            return "SentinelAI is currently unavailable."

        ctx = "No active scan data available."
        if scan_result:
            ctx = f"Scan State: {scan_result.state.value} | Threat Level: {getattr(scan_result, 'threat_level', 'Unknown')}"

        history_str = "\\n".join([f"{role}: {msg}" for role, msg in self.history[-6:]]) # keep last 3 turns
        prompt = (
            f"Context: {ctx}\\n"
            f"Conversation History:\\n{history_str}\\n\\n"
            f"User Question: {question}\\n\\n"
            "Answer the question concisely. Do not overstate individual features."
        )"""

new_ask = """    def ask(self, question: str, scan_result=None) -> str:
        if not self.provider or self.status != "READY":
            return "SentinelAI is currently unavailable."

        ctx = "No active scan data available. The user has not completed a scan yet."
        if scan_result:
            try:
                ctx = (
                    f"Scan State: {scan_result.state.value}\\n"
                    f"Threat Level: {getattr(scan_result, 'threat_level', 'Unknown')}\\n"
                    f"ML Executed: {getattr(scan_result, 'ml_executed', False)}\\n"
                )
                if getattr(scan_result, 'ml_executed', False):
                    ctx += f"ML Probability (malicious): {getattr(scan_result, 'ml_probability', 0.0):.4f}\\n"
                ctx += (
                    f"Files Inspected: {getattr(scan_result, 'files_inspected', 0)}\\n"
                    f"Processes Analyzed: {getattr(scan_result, 'processes_analyzed', 0)}\\n"
                    f"Scan Duration: {getattr(scan_result, 'elapsed_seconds', 0.0):.1f}s\\n"
                )
                features = getattr(scan_result, '_features', None)
                if features is not None and hasattr(features, 'shape') and features.shape == (1, 19):
                    import numpy as np
                    f_list = features[0].tolist()
                    FEATURE_NAMES = [
                        "total_processes", "suspicious_process_count", "avg_entropy",
                        "max_entropy", "high_entropy_region_count", "malfind_injection_count",
                        "crypto_dll_count", "cmd_vssadmin_count", "network_connection_count",
                        "unique_external_ips", "file_handle_count", "registry_handle_count",
                        "orphan_process_count", "powershell_process_count",
                        "unsigned_module_count", "suspicious_mutex_count",
                        "abnormal_privilege_count", "suspicious_thread_count",
                        "defender_tampering_count"
                    ]
                    ctx += "\\nExtracted ML Features (19):\\n"
                    for name, val in zip(FEATURE_NAMES, f_list):
                        ctx += f"  {name}: {val:.2f}\\n"
                if getattr(scan_result, 'error_message', None):
                    ctx += f"\\nScan Errors: {scan_result.error_message}\\n"
            except Exception:
                pass

        history_str = "\\n".join([f"{role}: {msg}" for role, msg in self.history[-6:]]) # keep last 3 turns
        prompt = (
            f"Context from SentinelML:\\n{ctx}\\n"
            f"Conversation History:\\n{history_str}\\n\\n"
            f"User Question: {question}\\n\\n"
            "Answer the question based strictly on the provided scan data. "
            "Do not fabricate scan values. If no scan data is available, say so explicitly. "
            "Do not override the SentinelML classification. Keep responses concise and professional."
        )"""

if old_ask in content:
    content = content.replace(old_ask, new_ask)
    with open("ai/sentinel_ai.py", "w", encoding="utf-8") as f:
        f.write(content)
    print("Updated ask() context in sentinel_ai.py")
else:
    print("Pattern not found - checking for differences...")
    # Find actual ask() function
    idx = content.find("def ask(self, question: str, scan_result=None)")
    print(f"ask() found at index: {idx}")
    print(repr(content[idx:idx+400]))
