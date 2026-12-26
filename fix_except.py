with open("gui/startup_animation.py", "r", encoding="utf-8") as f:
    c = f.read()
c = c.replace("except:", "except Exception:")
with open("gui/startup_animation.py", "w", encoding="utf-8") as f:
    f.write(c)

with open("utils/platform_utils.py", "r", encoding="utf-8") as f:
    c = f.read()
c = c.replace("except:", "except Exception:")
with open("utils/platform_utils.py", "w", encoding="utf-8") as f:
    f.write(c)
