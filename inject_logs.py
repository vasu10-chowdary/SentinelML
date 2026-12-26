with open("gui/pages/sentinel_ai_page.py", "r", encoding="utf-8") as f:
    c = f.read()

c = c.replace("def _process():", "def _process():\n            import logging\n            logging.getLogger('ai_debug').info(f'Starting _process for text: {text}')")
c = c.replace("reply = copilot.ask(text, scan_res)", "reply = copilot.ask(text, scan_res)\n                    logging.getLogger('ai_debug').info(f'copilot.ask returned: {reply}')")
c = c.replace("self.after(0, lambda: self._on_message_received(thinking_start, reply))", "logging.getLogger('ai_debug').info('Scheduling _on_message_received')\n                self.after(0, lambda: self._on_message_received(thinking_start, reply))")
c = c.replace("except Exception as e:", "except Exception as e:\n                logging.getLogger('ai_debug').error(f'Exception in _process: {e}')")
c = c.replace("def _on_message_received(self, start_idx: str, reply: str):", "def _on_message_received(self, start_idx: str, reply: str):\n        import logging\n        logging.getLogger('ai_debug').info(f'Executing _on_message_received with reply: {reply}')")

with open("gui/pages/sentinel_ai_page.py", "w", encoding="utf-8") as f:
    f.write(c)
