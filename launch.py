import subprocess

subprocess.Popen(["python", "test_speed_parallel.py", "Hello SentinelAI. Reply with exactly: AI_TEST_OK", "1"])
subprocess.Popen(["python", "test_speed_parallel.py", "Hello SentinelAI. Reply with exactly: AI_TEST_OK", "2"])
subprocess.Popen(["python", "test_speed_parallel.py", "Hello SentinelAI. Reply with exactly: AI_TEST_OK", "3"])

subprocess.Popen(["python", "test_speed_parallel.py", "What is ransomware?", "4"])
subprocess.Popen(["python", "test_speed_parallel.py", "What is ransomware?", "5"])
subprocess.Popen(["python", "test_speed_parallel.py", "What is ransomware?", "6"])

print("Launched 6 parallel tests.")
