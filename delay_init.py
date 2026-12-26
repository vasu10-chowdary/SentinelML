with open('gui/main_window.py', 'r', encoding='utf-8') as f:
    content = f.read()

replacement = """        def _init_thread():
            try:
                import time
                import logging
                log = logging.getLogger(__name__)
                # Wait for 3D animation to finish before doing heavy imports that block the GIL
                log.info("Delaying background init to avoid freezing startup animation...")
                time.sleep(3.0)
                
                # 1. Start SentinelGuard
                from guard.sentinel_guard import get_guard_instance"""

content = content.replace('        def _init_thread():\n            try:\n                # 1. Start SentinelGuard\n                from guard.sentinel_guard import get_guard_instance', replacement)

with open('gui/main_window.py', 'w', encoding='utf-8') as f:
    f.write(content)
print("Added delay to background init thread.")
