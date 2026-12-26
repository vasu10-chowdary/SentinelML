import os

with open('ai/sentinel_ai.py', 'r', encoding='utf-8') as f:
    content = f.read()

demo_prov = """class DemoProvider(AIProvider):
    def get_name(self) -> str:
        return "Simulated (DEMO MODE)"
        
    def is_available(self) -> bool:
        return True
        
    def generate(self, prompt: str, system_prompt: Optional[str] = None) -> Tuple[bool, str]:
        import time
        time.sleep(1.5)
        
        if "SAFE" in prompt:
            res = "[DEMO MODE] Based on the extracted behavioral indicators, the system appears benign. Filesystem entropy is within normal bounds (avg < 6.5), and process handle counts are standard. No ransomware-like file extensions were detected."
        elif "WARNING" in prompt:
            res = "[DEMO MODE] Suspicious activity detected. The system shows elevated file modification rates and a high process count. While this could be a heavy legitimate workload, the pattern strongly resembles early-stage ransomware preparation. Recommended action: run a deeper scan."
        else:
            res = "[DEMO MODE] High-confidence malicious behavior detected. High entropy files (.encrypted) and elevated vssadmin usage indicate ransomware behavior. Disconnect immediately."
            
        return True, res

"""

if "DemoProvider" not in content:
    content = content.replace("log = logging.getLogger(__name__)", "log = logging.getLogger(__name__)\n\n" + demo_prov)
    
    init_logic = """
        import sys
        if "--demo" in sys.argv:
            self.provider = DemoProvider()
            self.status = "READY"
            log.info("SentinelAI initialized with Simulated Demo Provider")
            return
            
        if backend in ("auto", "gemini"):"""
        
    content = content.replace("if backend in (\"auto\", \"gemini\"):", init_logic)

with open('ai/sentinel_ai.py', 'w', encoding='utf-8') as f:
    f.write(content)
