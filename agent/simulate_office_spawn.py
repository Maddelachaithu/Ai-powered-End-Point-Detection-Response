import os
import sys
import shutil
import subprocess
import time

AGENT_DIR = os.path.dirname(os.path.abspath(__file__))
MOCK_EXCEL_PATH = os.path.join(AGENT_DIR, "excel.exe")

print("=" * 60)
print("     OFFICE SHELL SPAWN SIMULATOR (T1059)")
print("=" * 60)
print(f"Creating mock Excel binary: {MOCK_EXCEL_PATH}")

try:
    # 1. Copy python interpreter to mock excel.exe name
    shutil.copy(sys.executable, MOCK_EXCEL_PATH)
    print("[+] Successfully copied python executable to excel.exe")
    
    # 2. Run mock excel.exe to spawn powershell
    # We write a short python snippet to be executed by excel.exe
    cmd_code = (
        "import subprocess; "
        "import time; "
        "print('[excel.exe] Spawning powershell child process...'); "
        "p = subprocess.Popen(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', 'Start-Sleep -Seconds 6']); "
        "p.wait(); "
        "print('[excel.exe] Powershell child process terminated.');"
    )
    
    print("[!] Executing mock excel.exe script...")
    result = subprocess.run([MOCK_EXCEL_PATH, "-c", cmd_code], text=True)
    
    print("[+] Execution finished.")

except Exception as e:
    print(f"[-] Simulation error: {e}")

finally:
    # 3. Clean up the copied file
    time.sleep(1.0)
    if os.path.exists(MOCK_EXCEL_PATH):
        try:
            os.remove(MOCK_EXCEL_PATH)
            print("[+] Cleaned up mock excel.exe binary.")
        except Exception as e:
            print(f"[-] Cleanup warning (mock binary might still be locked): {e}")
            # Try once more after a brief sleep
            time.sleep(2.0)
            try:
                os.remove(MOCK_EXCEL_PATH)
                print("[+] Cleanup retry successful.")
            except Exception:
                pass
print("=" * 60)
