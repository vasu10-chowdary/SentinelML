import os

filepath = 'gui/startup_animation.py'
with open(filepath, 'r', encoding='utf-8') as f:
    content = f.read()

if 'main_window.focus_force()' not in content:
    old_code = """                for child, info in hidden_children:
                    try:
                        child.grid(**info)
                    except Exception:
                        pass
                return"""
    new_code = """                for child, info in hidden_children:
                    try:
                        child.grid(**info)
                    except Exception:
                        pass
                
                # CRITICAL FIX: Restore focus to main window so first click works
                try:
                    main_window.focus_set()
                    main_window.focus_force()
                except:
                    pass
                return"""
    content = content.replace(old_code, new_code)
    
    with open(filepath, 'w', encoding='utf-8') as f:
        f.write(content)
    print("Fixed focus issue in startup_animation.py")
else:
    print("Already fixed.")
