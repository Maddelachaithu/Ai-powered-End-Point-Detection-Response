import os
import sys
import time
import socket
import hashlib
import re
import subprocess
import requests
import psutil

# Configuration
BACKEND_URL = "http://127.0.0.1:5000"
CHECK_INTERVAL = 2  # Seconds between checks
HEARTBEAT_INTERVAL = 10  # Seconds between heartbeats

# Resolve directories
AGENT_DIR = os.path.dirname(os.path.abspath(__file__))
TEST_WATCH_DIR = os.path.join(AGENT_DIR, "test_watch_dir")
if not os.path.exists(TEST_WATCH_DIR):
    os.makedirs(TEST_WATCH_DIR)

# Get Hostname
HOSTNAME = socket.gethostname()

# Registry check setup (Windows only)
IS_WINDOWS = sys.platform.startswith('win')
winreg = None
if IS_WINDOWS:
    try:
        import winreg
    except ImportError:
        pass

# Known Malicious Hashes (Simulated list of SHA-256 hashes for testing)
MALICIOUS_HASHES = {
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",  # Empty file hash
    "0000000000000000000000000000000000000000000000000000000000000000",  # Mock hash
    "44d88612fe8383e36e84c17fa73f8a3d531553c6e5e8e89f81be782618e47605"   # Mock malware hash
}

# Caching structures to optimize performance
signature_cache = {}  # exe_path -> "Valid" | "Unsigned" | "Error"
hash_cache = {}       # exe_path -> sha256_hash
known_pids = set()    # Active PIDs from last scan to detect new process spawns
registry_snapshot = {}  # registry_path\\key_name -> value

# File monitoring state
file_snapshot = {}  # filepath -> mtime
file_events = {}    # filepath -> timestamp
last_ransomware_alert = 0
ransomware_cooldown = 15

# --- Helper functions ---

def compute_sha256(filepath):
    if filepath in hash_cache:
        return hash_cache[filepath]
    if not os.path.exists(filepath):
        return None
    try:
        sha256_hash = hashlib.sha256()
        with open(filepath, "rb") as f:
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)
        file_hash = sha256_hash.hexdigest()
        hash_cache[filepath] = file_hash
        return file_hash
    except Exception:
        return None

def verify_windows_signature(filepath):
    """
    Checks if a Windows executable has a valid digital signature.
    Uses Get-AuthenticodeSignature via PowerShell, cached to avoid overhead.
    """
    if filepath in signature_cache:
        return signature_cache[filepath]
    
    if not IS_WINDOWS or not os.path.exists(filepath):
        return "Unsigned"

    try:
        # Run lightweight powershell command to get signature status
        cmd = [
            "powershell.exe", 
            "-NoProfile", 
            "-NonInteractive", 
            "-Command", 
            f"(Get-AuthenticodeSignature '{filepath}').Status"
        ]
        result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=3)
        status = result.stdout.strip()
        if status == "Valid":
            signature_cache[filepath] = "Valid"
        else:
            signature_cache[filepath] = "Unsigned"
    except Exception:
        signature_cache[filepath] = "Error"
        
    return signature_cache[filepath]

def send_alert(severity, category, description, process_name=None, pid=None, mitre_technique=None, raw_data=None):
    payload = {
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "severity": severity,
        "category": category,
        "description": description,
        "process_name": process_name,
        "pid": pid,
        "mitre_technique": mitre_technique,
        "host": HOSTNAME,
        "raw_data": raw_data or {}
    }
    
    print(f"\n[ALERT - {severity}] Category: {category} | MITRE: {mitre_technique}")
    print(f"Description: {description}")
    
    try:
        r = requests.post(f"{BACKEND_URL}/api/alerts", json=payload, timeout=3)
        if r.status_code == 201:
            print("[+] Alert successfully submitted to backend.")
        else:
            print(f"[-] Backend returned status code {r.status_code}: {r.text}")
    except Exception as e:
        print(f"[-] Failed to send alert to backend: {e}")

def send_heartbeat():
    try:
        r = requests.post(f"{BACKEND_URL}/api/heartbeat", json={"host": HOSTNAME}, timeout=3)
        if r.status_code == 200:
            print(f"[*] Heartbeat sent successfully (Host: {HOSTNAME})")
    except Exception as e:
        print(f"[-] Heartbeat check failed: Backend server might be down. ({e})")

# --- Registry Monitoring ---

def get_registry_snapshot():
    """
    Reads Run persistence keys from HKEY_CURRENT_USER and HKEY_LOCAL_MACHINE.
    Returns a dict of key_path\\name -> value.
    """
    snapshot = {}
    if not IS_WINDOWS or not winreg:
        return snapshot

    targets = [
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run")
    ]

    for hkey, path in targets:
        try:
            with winreg.OpenKey(hkey, path, 0, winreg.KEY_READ) as key:
                info = winreg.QueryInfoKey(key)
                for i in range(info[1]):
                    name, value, _ = winreg.EnumValue(key, i)
                    full_path = f"{'HKCU' if hkey == winreg.HKEY_CURRENT_USER else 'HKLM'}\\{path}\\{name}"
                    snapshot[full_path] = value
        except Exception:
            pass # Gracefully skip if access denied or key missing

    return snapshot

def monitor_registry():
    global registry_snapshot
    current_snapshot = get_registry_snapshot()
    if not registry_snapshot:
        # Initial snapshot
        registry_snapshot = current_snapshot
        return

    # Compare snapshots
    for full_path, val in current_snapshot.items():
        if full_path not in registry_snapshot:
            # New run key persistence entry detected!
            desc = f"New persistent autostart entry added: {full_path} -> '{val}'"
            send_alert(
                severity="HIGH",
                category="registry_persistence",
                description=desc,
                mitre_technique="T1547.001",
                raw_data={"registry_path": full_path, "value": val}
            )
            
    # Update local snapshot
    registry_snapshot = current_snapshot

# --- File System Ransomware Monitor (Polling Workaround for Python 3.13) ---

def monitor_files():
    global file_snapshot, file_events, last_ransomware_alert
    if not os.path.exists(TEST_WATCH_DIR):
        return

    try:
        current_files = os.listdir(TEST_WATCH_DIR)
    except Exception:
        return

    now = time.time()
    current_snapshot = {}
    changed_files = []

    for f in current_files:
        filepath = os.path.join(TEST_WATCH_DIR, f)
        if not os.path.isfile(filepath):
            continue
        try:
            mtime = os.path.getmtime(filepath)
            current_snapshot[filepath] = mtime
            
            # If file is new or modified
            if filepath not in file_snapshot:
                changed_files.append(filepath)
            elif mtime != file_snapshot[filepath]:
                changed_files.append(filepath)
        except Exception:
            pass

    # Check for deleted files
    for filepath in file_snapshot:
        if filepath not in current_snapshot:
            changed_files.append(filepath)

    # Initialize snapshot on first run
    if not file_snapshot:
        file_snapshot = current_snapshot
        return

    file_snapshot = current_snapshot

    # Record changes
    for filepath in changed_files:
        file_events[filepath] = now

    # Clean old events (older than 10 seconds)
    file_events = {path: t for path, t in file_events.items() if now - t <= 10}

    # Analyze
    if len(file_events) >= 5:
        if now - last_ransomware_alert > ransomware_cooldown:
            last_ransomware_alert = now
            desc = (
                f"Possible Ransomware Activity! Detected {len(file_events)} unique file "
                f"creations/modifications/deletions within 10 seconds in the test folder."
            )
            send_alert(
                severity="CRITICAL",
                category="ransomware_activity",
                description=desc,
                mitre_technique="T1486",
                raw_data={"modified_files": list(file_events.keys())}
            )

# --- Process Monitoring ---

def monitor_processes():
    global known_pids
    current_pids = set()
    
    # Target office parent names
    office_apps = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"}
    # Target shell spawn names
    shell_apps = {"powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe", "pwsh.exe"}

    for proc in psutil.process_iter(['pid', 'name', 'exe', 'cmdline', 'create_time', 'ppid']):
        try:
            info = proc.info
            pid = info['pid']
            current_pids.add(pid)
            
            # Check if this PID is newly spawned since last scan
            is_new = pid not in known_pids
            
            exe_path = info['exe']
            name = info['name']
            cmdline = info['cmdline'] or []
            ppid = info['ppid']
            
            if not exe_path or not name:
                continue

            # Case insensitivity
            name_lower = name.lower()

            # 1. Known malware hash detection
            file_hash = compute_sha256(exe_path)
            if file_hash and file_hash in MALICIOUS_HASHES:
                desc = f"Process '{name}' matches a known malicious signature hash: {file_hash}"
                send_alert(
                    severity="CRITICAL",
                    category="malware_hash",
                    description=desc,
                    process_name=name,
                    pid=pid,
                    mitre_technique="T1204",
                    raw_data={"exe_path": exe_path, "sha256": file_hash}
                )

            # Rest of checks only run on NEW process spawns to avoid flooding logs
            if is_new:
                # 2. Suspicious Parent-Child Process Chain
                if ppid:
                    try:
                        parent_proc = psutil.Process(ppid)
                        parent_name = parent_proc.name().lower()
                        if parent_name in office_apps and name_lower in shell_apps:
                            desc = f"Suspicious Child Process Spawn: Office app '{parent_proc.name()}' (PID: {ppid}) spawned a command shell '{name}' (PID: {pid})"
                            send_alert(
                                severity="HIGH",
                                category="process_spawn",
                                description=desc,
                                process_name=name,
                                pid=pid,
                                mitre_technique="T1059",
                                raw_data={"parent_pid": ppid, "parent_name": parent_proc.name(), "cmdline": cmdline}
                            )
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        pass

                # 3. Unsigned executables launched from Temp or Downloads folders
                if any(folder in exe_path.lower() for folder in [r"\appdata\local\temp", r"\downloads"]):
                    sig_status = verify_windows_signature(exe_path)
                    if sig_status == "Unsigned":
                        desc = f"Execution of unsigned binary in temporary directory: '{name}' in path '{exe_path}'"
                        send_alert(
                            severity="HIGH",
                            category="suspicious_execution",
                            description=desc,
                            process_name=name,
                            pid=pid,
                            mitre_technique="T1204",
                            raw_data={"exe_path": exe_path, "signature_status": sig_status}
                        )

                # 4. Obfuscated powershell command execution
                if name_lower in ["powershell.exe", "pwsh.exe"]:
                    cmdline_str = " ".join(cmdline).lower()
                    # Look for encoded execution flags: -encodedcommand, -enc, -e, etc.
                    enc_match = re.search(r"\s-(enc(odedcommand)?|e(c)?)\s+[a-za-z0-9+/=]{10,}", cmdline_str)
                    # Look for high count of character escape obfuscation symbols
                    backtick_count = cmdline_str.count("`")
                    caret_count = cmdline_str.count("^")
                    
                    if enc_match or backtick_count > 4 or caret_count > 4:
                        desc = f"Obfuscated PowerShell arguments detected for PID {pid}."
                        send_alert(
                            severity="HIGH",
                            category="suspicious_execution",
                            description=desc,
                            process_name=name,
                            pid=pid,
                            mitre_technique="T1059",
                            raw_data={"cmdline": cmdline, "matched_encoded": bool(enc_match), "backtick_count": backtick_count, "caret_count": caret_count}
                        )

        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
            
    known_pids = current_pids

# --- Main execution ---

if __name__ == "__main__":
    print("=" * 60)
    print("           ENDPOINT SENTINEL - MONITORING AGENT")
    print("=" * 60)
    print(f"Host machine: {HOSTNAME}")
    print(f"Operating System: {sys.platform}")
    print(f"Monitoring test folder: {TEST_WATCH_DIR}")
    print(f"Backend Server: {BACKEND_URL}")
    print("Press Ctrl+C to stop.")
    print("=" * 60)

    # Initialize snapshot states
    for proc in psutil.process_iter(['pid']):
        try:
            known_pids.add(proc.info['pid'])
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
            
    if IS_WINDOWS:
        registry_snapshot = get_registry_snapshot()
        
    # Init file snapshot
    try:
        file_snapshot = {
            os.path.join(TEST_WATCH_DIR, f): os.path.getmtime(os.path.join(TEST_WATCH_DIR, f))
            for f in os.listdir(TEST_WATCH_DIR)
            if os.path.isfile(os.path.join(TEST_WATCH_DIR, f))
        }
    except Exception:
        file_snapshot = {}

    last_heartbeat = 0

    try:
        while True:
            # 1. Heartbeat
            now = time.time()
            if now - last_heartbeat >= HEARTBEAT_INTERVAL:
                send_heartbeat()
                last_heartbeat = now

            # 2. Process check
            monitor_processes()

            # 3. Registry check (Windows only)
            if IS_WINDOWS:
                monitor_registry()

            # 4. File monitor check
            monitor_files()

            time.sleep(CHECK_INTERVAL)

    except KeyboardInterrupt:
        print("\nStopping Agent...")
