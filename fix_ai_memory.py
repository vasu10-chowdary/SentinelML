import sys

with open('ai/sentinel_ai.py', 'r', encoding='utf-8') as f:
    content = f.read()

# I will add history to SentinelAI
if "self.history = []" not in content:
    content = content.replace("self.status = \"NOT_CONFIGURED\"", "self.status = \"NOT_CONFIGURED\"\n        self.history = []")
    
    # In ask() method, inject history
    old_ask = """        prompt = (
            f"Context: {ctx}\\n"
            f"User Question: {question}\\n\\n"
            "Answer the question concisely. Do not overstate individual features."
        )"""
        
    new_ask = """        history_str = "\\n".join([f"{role}: {msg}" for role, msg in self.history[-6:]]) # keep last 3 turns
        prompt = (
            f"Context: {ctx}\\n"
            f"Conversation History:\\n{history_str}\\n\\n"
            f"User Question: {question}\\n\\n"
            "Answer the question concisely. Do not overstate individual features."
        )
        self.history.append(("User", question))"""
        
    content = content.replace(old_ask, new_ask)
    
    old_return = """        success, response = self.provider.generate(prompt, self.system_prompt)
        return response if success else f"AI Request failed: {response}\""""
        
    new_return = """        success, response = self.provider.generate(prompt, self.system_prompt)
        if success:
            self.history.append(("SentinelAI", response))
            return response
        return f"AI Request failed: {response}\""""
        
    content = content.replace(old_return, new_return)
    
    # Add a method to clear history
    content += """
    def clear_history(self):
        self.history = []
"""
    
    with open('ai/sentinel_ai.py', 'w', encoding='utf-8') as f:
        f.write(content)
print("Updated sentinel_ai.py with history")
