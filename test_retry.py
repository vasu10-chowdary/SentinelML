import time
import requests
import datetime
import config as cfg

config = cfg.load()
api_key = config.get("ai", {}).get("gemini_api_key", "")
url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-3.6-flash:generateContent?key={api_key}"
payload = {"contents": [{"parts": [{"text": "Reply only with: AI_TEST_OK"}]}]}
headers = {"Content-Type": "application/json"}

max_retries = 5
base_delay = 2.0

total_start = time.time()
total_request_time = 0
total_backoff_time = 0
final_status = None
final_response = None

print("=== RETRY SEQUENCE ===")
for attempt in range(max_retries + 1):
    print(f"Attempt {attempt + 1}")
    start = time.time()
    start_fmt = datetime.datetime.fromtimestamp(start).strftime('%H:%M:%S')
    print(f"Start: {start_fmt}")
    
    status_or_exception = ""
    reason = ""
    success = False
    
    try:
        r = requests.post(url, headers=headers, json=payload, timeout=60)
        end = time.time()
        duration = end - start
        total_request_time += duration
        
        end_fmt = datetime.datetime.fromtimestamp(end).strftime('%H:%M:%S')
        print(f"End: {end_fmt}")
        print(f"Duration: {duration:.3f} sec")
        
        status_or_exception = str(r.status_code)
        print(f"Status: {status_or_exception}")
        
        if r.status_code == 200:
            success = True
            final_status = "200"
            data = r.json()
            try:
                final_response = data["candidates"][0]["content"]["parts"][0]["text"].strip()
            except:
                final_response = "Malformed response"
            break
            
        if r.status_code in (429, 500, 502, 503, 504):
            reason = "rate limited or server error"
        else:
            reason = "other HTTP error"
            break
            
    except Exception as e:
        end = time.time()
        duration = end - start
        total_request_time += duration
        
        end_fmt = datetime.datetime.fromtimestamp(end).strftime('%H:%M:%S')
        print(f"End: {end_fmt}")
        print(f"Duration: {duration:.3f} sec")
        
        status_or_exception = type(e).__name__
        print(f"Exception: {status_or_exception} - {str(e)}")
        reason = "exception"
        if not isinstance(e, requests.exceptions.Timeout):
            break

    if attempt < max_retries:
        print(f"Reason: {reason}")
        print(f"Backoff: {base_delay} sec\n")
        time.sleep(base_delay)
        total_backoff_time += base_delay
        base_delay *= 2
    else:
        print("Max retries reached.\n")
        
print("=== SUMMARY ===")
print(f"Total API time: {time.time() - total_start:.3f}s")
print(f"Total network/request time: {total_request_time:.3f}s")
print(f"Total backoff time: {total_backoff_time:.3f}s")
print(f"Number of attempts: {attempt + 1}")
print(f"Final HTTP status: {final_status}")
print(f"Final response: {final_response}")
print(f"Total end-to-end time: {time.time() - total_start:.3f}s")
