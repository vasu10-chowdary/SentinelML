import logging
from typing import Optional, Dict, Tuple
from ai.provider import AIProvider, OllamaProvider, GeminiProvider

log = logging.getLogger(__name__)

class DemoProvider(AIProvider):
    def get_name(self) -> str:
        return "Simulated (DEMO MODE)"

    def is_available(self) -> bool:
        return True

    def generate(self, prompt: str, system_prompt: Optional[str] = None) -> Tuple[bool, str]:
        import time
        time.sleep(1.0)

        if "SAFE" in prompt:
            res = "[DEMO MODE] Based on the extracted behavioral indicators, the system appears benign. Filesystem entropy is within normal bounds (avg < 6.5), and process handle counts are standard. No ransomware-like file extensions were detected."
        elif "WARNING" in prompt:
            res = "[DEMO MODE] Suspicious activity detected. The system shows elevated file modification rates and a high process count. While this could be a heavy legitimate workload, the pattern strongly resembles early-stage ransomware preparation. Recommended action: run a deeper scan."
        else:
            res = "[DEMO MODE] High-confidence malicious behavior detected. High entropy files (.encrypted) and elevated vssadmin usage indicate ransomware behavior. Disconnect immediately."

        return True, res



class SentinelAI:
    def __init__(self, config: Dict):
        self.config = config
        self.provider: Optional[AIProvider] = None
        self.status = "NOT_CONFIGURED"
        self.history = []

        self.system_prompt = (
            "You are SentinelAI, a Security Copilot assisting users with SentinelML V2.\n"
            "SentinelML is an ML-powered ransomware and behavioral detection tool.\n"
            "Your role is to EXPLAIN security scans and indicators, NOT to detect them.\n"
            "The Random Forest ML classifier makes the authoritative security decision. You must NEVER override or contradict its classification.\n"
            "If the ML classification is WARNING or THREAT_DETECTED, do NOT say it is SAFE.\n"
            "If the ML classification is SAFE, do NOT invent threats.\n"
            "When process visibility is limited (e.g. running as standard user where system processes were denied inspection), mention this limitation clearly as plain numbers. You must NOT claim the system is fully safe or clean when visibility is limited; you may only restate that the ML model classified the inspected components as SAFE.\n"
            "Do NOT invent file names, processes, or malware families. Base everything on the provided scan context.\n"
            "Always be defensive. Recommend safe practices."
        )

    def initialize(self) -> None:
        self.status = "INITIALIZING"
        self.status_detail = ""
        enabled = self.config.get("enabled", self.config.get("enable_ai", False))
        if not enabled:
            self.status = "DISABLED"
            return

        backend = self.config.get("backend", self.config.get("ai_backend", "auto"))

        import sys
        if "--demo" in sys.argv:
            self.provider = DemoProvider()
            self.status = "READY"
            log.info("SentinelAI initialized with Simulated Demo Provider")
            return
            
        prov = None
        if backend in ("auto", "gemini"):
            api_key = self.config.get("gemini_api_key", "")
            if api_key:
                prov = GeminiProvider(api_key)
        elif backend == "ollama":
            prov = OllamaProvider()
            
        if prov:
            status_code, msg = prov.is_available()
            self.status = status_code
            self.status_detail = msg
            if status_code == "READY":
                self.provider = prov
                log.info(f"SentinelAI initialized with {prov.get_name()}")
            else:
                self.provider = prov  # Keep it so we know which one failed
                log.warning(f"SentinelAI init failed: {status_code} - {msg}")
            return
                
        self.status = "NOT_CONFIGURED"
        self.status_detail = "No backend configured."
        self.history = []
        log.warning("SentinelAI enabled but no backend available.")

    def explain_scan(self, scan_result) -> str:
        if not self.provider or self.status != "READY":
            return "SentinelAI is currently unavailable. Ensure it is enabled and configured in Settings."
            
        try:
            # Build context
            ctx = f"Scan State: {scan_result.state.value}\n"
            if getattr(scan_result, 'simulated', False):
                ctx += (
                    f"Simulated Telemetry: True (source={getattr(scan_result, 'external_source', 'demo/fake_ransomware.py')}, "
                    f"scenario={getattr(scan_result, 'scenario_title', 'Simulated')})\n"
                )
            ctx += f"Threat Level: {getattr(scan_result, 'threat_level', 'Unknown')}\n"
            if getattr(scan_result, 'ml_executed', False):
                ctx += f"ML Probability: {getattr(scan_result, 'ml_probability', 0.0):.4f}\n"
                
            ctx += f"Files Inspected: {getattr(scan_result, 'files_inspected', 0)}\n"
            ctx += f"Processes Analyzed: {getattr(scan_result, 'processes_analyzed', 0)}\n"
            
            visibility = getattr(scan_result, 'visibility', None)
            if visibility and isinstance(visibility, dict):
                ctx += (
                    f"Scan Visibility: is_admin={visibility.get('is_admin', False)}, "
                    f"inspected={visibility.get('inspected', 0)}, "
                    f"denied={visibility.get('denied', 0)}, "
                    f"denied_ratio={visibility.get('denied_ratio', 0.0):.2%}\n"
                )
            
            features = getattr(scan_result, '_features', None)
            if features is not None and features.shape == (1, 19):
                ctx += "\nExtracted Features (19):\n"
                import numpy as np
                f_list = features[0].tolist()
                ctx += f"Total Processes: {f_list[0]}\n"
                ctx += f"Avg Entropy: {f_list[2]:.2f}\n"
                ctx += f"Network Conns: {f_list[8]}\n"
                # Simplified list to save prompt space
            
            if getattr(scan_result, 'behavioral_assessment', None):
                beh = scan_result.behavioral_assessment
                ctx += f"Live Behavioural Verdict: {beh.get('verdict', 'Unknown')}\n"
                ctx += f"Live Behavioural Summary: {beh.get('summary', '')}\n"

            if getattr(scan_result, 'ood_detected', False):
                ood = getattr(scan_result, 'ood_details', {}) or {}
                ctx += f"Model Reliability: OUT_OF_DISTRIBUTION (raw={getattr(scan_result, 'raw_threat_level', 'Unknown')}, max_z={ood.get('max_abs_z', 0.0)})\n"
                ctx += f"OOD Summary: {ood.get('summary', '')}\n"

            if getattr(scan_result, 'error_message', None):
                ctx += f"\nErrors: {scan_result.error_message}\n"
                
            prompt = (
                f"Context from SentinelML Scan:\n{ctx}\n\n"
                "Please explain this scan result to the user. "
                "Include: 1) What the classification means 2) What behavioral indicators stood out (if any) "
                "3) Why it got this classification 4) Defensive recommended actions. "
                "Keep it concise, clear, and professional."
            )
            
            success, response = self.provider.generate(prompt, self.system_prompt)
            if success:
                return response
            else:
                return self._generate_fallback_summary(scan_result, response)
        except Exception as e:
            return self._generate_fallback_summary(scan_result, str(e))
            
    def _generate_fallback_summary(self, scan_result, error_msg: str) -> str:
        """Deterministic fallback summary when generative AI is unavailable."""
        state = scan_result.state.value
        threat = getattr(scan_result, 'threat_level', 'Unknown')
        prob = getattr(scan_result, 'ml_probability', 0.0)
        
        if getattr(scan_result, 'simulated', False):
            fallback = (
                "SENTINELAI TEMPORARILY UNAVAILABLE\n\n"
                f"AI analysis could not be generated ({error_msg}).\n\n"
                "--- [SIMULATED TELEMETRY] RESULT SUMMARY ---\n\n"
                f"Source: {getattr(scan_result, 'external_source', 'demo/fake_ransomware.py')}\n"
                f"Simulated Result: {threat} ({state})\n"
            )
        else:
            fallback = (
                "SENTINELAI TEMPORARILY UNAVAILABLE\n\n"
                f"AI analysis could not be generated because the configured language model is unreachable or overloaded.\n"
                f"Reason: {error_msg}\n\n"
                "--- SENTINELML RESULT SUMMARY ---\n\n"
                f"Your SentinelML result remains: {threat} ({state})\n"
            )
        if getattr(scan_result, 'ml_executed', False):
            fallback += f"Malicious Probability: {prob:.2f}\n\n"
            if getattr(scan_result, 'ood_detected', False) or threat == "UNRELIABLE_OOD":
                fallback += "SentinelML flagged this scan with a MODEL RELIABILITY WARNING (Out-of-Distribution) because live telemetry falls outside the training manifold. The preserved probability is unvalidated.\n"
            elif threat in ("THREAT DETECTED", "CRITICAL"):
                fallback += "SentinelML classified this scan as a THREAT because the malicious probability exceeded the high-confidence threshold. Immediate defensive action is required.\n"
            elif threat == "WARNING":
                fallback += "SentinelML classified this scan as a WARNING because the malicious probability was elevated above normal bounds but below the high-confidence threat threshold. Review system activity.\n"
            else:
                fallback += "SentinelML classified this scan as SAFE because the behavioral probability was within normal bounds.\n"
        else:
            fallback += "Machine learning analysis was not executed for this scan.\n"

        if getattr(scan_result, 'ood_detected', False):
            fallback += (
                "\nMODEL RELIABILITY WARNING (OUT-OF-DISTRIBUTION): Live host telemetry falls outside "
                "the training domain. The preserved probability is unvalidated and is neither a confirmed infection nor SAFE.\n"
            )

        visibility = getattr(scan_result, 'visibility', None)
        if visibility and isinstance(visibility, dict) and not visibility.get('is_admin', False) and visibility.get('denied', 0) > 0:
            fallback += f"\nNote: Scan ran with limited visibility ({visibility.get('denied')} processes denied). Consider running as administrator for a full scan.\n"
            
        fallback += "\nYou can still view details in the Threat Log or generate an incident report.\n"
        return fallback

    def ask(self, question: str, scan_result=None) -> str:
        if not self.provider or self.status != "READY":
            return "SentinelAI is currently unavailable."

        ctx = "No active scan data available. The user has not completed a scan yet."
        if scan_result:
            try:
                ctx = (
                    f"Scan State: {scan_result.state.value}\n"
                    f"Threat Level: {getattr(scan_result, 'threat_level', 'Unknown')}\n"
                    f"ML Executed: {getattr(scan_result, 'ml_executed', False)}\n"
                )
                if getattr(scan_result, 'ml_executed', False):
                    ctx += f"ML Probability (malicious): {getattr(scan_result, 'ml_probability', 0.0):.4f}\n"
                ctx += (
                    f"Files Inspected: {getattr(scan_result, 'files_inspected', 0)}\n"
                    f"Processes Analyzed: {getattr(scan_result, 'processes_analyzed', 0)}\n"
                    f"Scan Duration: {getattr(scan_result, 'elapsed_seconds', 0.0):.1f}s\n"
                )
                visibility = getattr(scan_result, 'visibility', None)
                if visibility and isinstance(visibility, dict):
                    ctx += (
                        f"Scan Visibility: is_admin={visibility.get('is_admin', False)}, "
                        f"inspected={visibility.get('inspected', 0)}, "
                        f"denied={visibility.get('denied', 0)}, "
                        f"denied_ratio={visibility.get('denied_ratio', 0.0):.2%}\n"
                    )
                features = getattr(scan_result, '_features', None)
                if features is not None and hasattr(features, 'shape') and features.shape == (1, 19):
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
                    ctx += "\nExtracted ML Features (19):\n"
                    for name, val in zip(FEATURE_NAMES, f_list):
                        ctx += f"  {name}: {val:.2f}\n"
                if getattr(scan_result, 'ood_detected', False):
                    ood = getattr(scan_result, 'ood_details', {}) or {}
                    ctx += f"Model Reliability: OUT_OF_DISTRIBUTION (raw={getattr(scan_result, 'raw_threat_level', 'Unknown')}, max_z={ood.get('max_abs_z', 0.0)})\n"
                    ctx += f"OOD Summary: {ood.get('summary', '')}\n"

                if getattr(scan_result, 'error_message', None):
                    ctx += f"\nScan Errors: {scan_result.error_message}\n"
            except Exception:
                pass

        history_str = "\n".join([f"{role}: {msg}" for role, msg in self.history[-6:]])  # keep last 3 turns
        prompt = (
            f"Context from SentinelML:\n{ctx}\n"
            f"Conversation History:\n{history_str}\n\n"
            f"User Question: {question}\n\n"
            "Answer based strictly on the provided scan data. "
            "Do not fabricate scan values. If no scan data is available, say so explicitly. "
            "Do not override or second-guess the SentinelML classification. Keep responses concise and professional."
        )
        self.history.append(("User", question))
        success, response = self.provider.generate(prompt, self.system_prompt)
        if success:
            self.history.append(("SentinelAI", response))
            return response
        return (f"SENTINELAI TEMPORARILY UNAVAILABLE\n\nThe AI model is temporarily unavailable due to provider capacity or connectivity issues."
                f"\n\nReason: {response}\n\nYour SentinelML detection result is unaffected.")

    def clear_history(self):
        self.history = []
