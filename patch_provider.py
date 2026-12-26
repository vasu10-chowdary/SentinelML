with open("ai/provider.py", "r", encoding="utf-8") as f:
    c = f.read()

# Make sure we sanitize any error returned
sanitize_logic = """
            except Exception as e:
                err_str = str(e)
                if self.api_key and self.api_key in err_str:
                    err_str = err_str.replace(self.api_key, "[REDACTED]")
                return False, f"Error: {err_str}"
"""

# Replace the last generic exception
import re
c = re.sub(r"except Exception as e:\s*return False, f\"Error: \{str\(e\)\}\"", sanitize_logic.strip(), c)

with open("ai/provider.py", "w", encoding="utf-8") as f:
    f.write(c)
print("Sanitization applied to provider errors.")
