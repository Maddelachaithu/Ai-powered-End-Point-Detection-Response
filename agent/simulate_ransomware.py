import os
import time

AGENT_DIR = os.path.dirname(os.path.abspath(__file__))
TEST_DIR = os.path.join(AGENT_DIR, "test_watch_dir")

if not os.path.exists(TEST_DIR):
    os.makedirs(TEST_DIR)

print("=" * 60)
print("       RANSOMWARE ACTIVITY SIMULATOR (T1486)")
print("=" * 60)
print(f"Targeting: {TEST_DIR}")
print("Creating and encrypting (renaming) 25 files rapidly...")
print("=" * 60)

try:
    # 1. Create files
    created_files = []
    for i in range(25):
        filepath = os.path.join(TEST_DIR, f"important_data_doc_{i}.docx")
        with open(filepath, "w") as f:
            f.write("This is critical business intelligence data.")
        created_files.append(filepath)
        print(f"[+] Created: important_data_doc_{i}.docx")
        time.sleep(0.05) # Slower or faster delay
        
    print("\n[!] Triggering mass encryption simulation...")
    time.sleep(1.0)
    
    # 2. Rename files (encrypting simulation)
    for filepath in created_files:
        locked_path = filepath + ".locked"
        if os.path.exists(filepath):
            os.rename(filepath, locked_path)
            print(f"[!] Encrypted: {os.path.basename(filepath)} -> {os.path.basename(locked_path)}")
        time.sleep(0.1)

    print("\n[+] Ransomware simulation finished. Cleaning up locked files in 5 seconds...")
    time.sleep(5.0)
    
    for filepath in created_files:
        locked_path = filepath + ".locked"
        if os.path.exists(locked_path):
            os.remove(locked_path)
            
    print("[+] Cleanup complete. Test folder is clean.")

except KeyboardInterrupt:
    print("\n[-] Simulation interrupted.")
except Exception as e:
    print(f"[-] Simulation failed: {e}")
