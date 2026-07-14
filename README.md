# EndpointSentinel: Behavior-Based EDR Prototype

EndpointSentinel is a lightweight Endpoint Detection and Response (EDR) prototype designed to demonstrate real-time host-level telemetry logging, behavior-based threat detection, and centralized security analytics correlation. The goal of this portfolio project is to model security controls that passive endpoint agents use to identify and mitigate hostile execution chains (such as malicious process spawning and ransomware file encryption patterns) before dispatching structured JSON alerts to a centralized Security Operations Center (SOC) dashboard.

---

## Architecture Diagram

```mermaid
graph TD
    subgraph "Host Endpoint (Local Machine)"
        Agent[Python EDR Agent]
        ProcessMonitor[Process Auditor] --> Agent
        RegistryMonitor[Registry Autostart Monitor] --> Agent
        FileWatcher[Polling File System Watcher] --> Agent
    end

    subgraph "Central Management Console"
        Backend[Flask REST API Server]
        DB[(SQLite Database)]
        CorrelationEngine[Threat Correlation Engine]
        
        Agent -->|1. HTTP POST Alert / Heartbeat| Backend
        Backend -->|2. Query & Store| DB
        Backend -->|3. Threat Chain Analysis| CorrelationEngine
    end

    subgraph "Security Operations Center"
        Frontend[React + Tailwind CSS v4 Dashboard]
        Frontend -->|4. Poll live telemetry /api/alerts| Backend
    end
```

---

## MITRE ATT&CK Mapping Table

EndpointSentinel translates endpoint events directly into MITRE ATT&CK techniques:

| Threat Category | Technique ID | Technique Name | Detection Criteria | Initial Severity |
| :--- | :--- | :--- | :--- | :--- |
| **Process Spawn** | `T1059` | Command and Scripting Interpreter | Office applications (`excel.exe`, etc.) spawning shell child processes (`powershell.exe`, `cmd.exe`). | **HIGH** *(Escalates to CRITICAL on repeated spawns)* |
| **Suspicious Execution** | `T1204` | User Execution | Launching unsigned binaries from temporary storage (`AppData\Local\Temp`) or `Downloads` directories. | **HIGH** |
| **Registry Persistence** | `T1547.001` | Boot or Logon Autostart: Registry Run Keys | Writing new autostart executable paths into the system Run registry folders (`HKCU` or `HKLM` Run subkeys). | **HIGH** |
| **Ransomware Activity** | `T1486` | Data Encrypted for Impact | Rapid creations, alterations, or renames ($\ge 5$ files in 10s) in the watched folder. | **CRITICAL** |
| **Malware Hash Match** | `T1204` | User Execution: Known Malware Hash | Computes active process SHA-256 binary hash and matches it against a local malicious database signature. | **CRITICAL** |

---

## Setup & Run Instructions

### Prerequisites
* Python 3.9+ (Tested on Python 3.13)
* Node.js 18+ (with npm)

### 1. Central Backend Configuration
1. Open a terminal and navigate to [backend/](file:///c:/Users/madde/OneDrive/Desktop/Ai Powered End-Point Detection Response/backend/).
2. Install the Python requirements:
   ```bash
   pip install -r requirements.txt
   ```
3. Launch the Flask API server:
   ```bash
   python app.py
   ```
   *The backend will boot up and host its service locally on `http://127.0.0.1:5000`.*

### 2. Endpoint Agent Configuration
1. Open a second terminal and navigate to [agent/](file:///c:/Users/madde/OneDrive/Desktop/Ai Powered End-Point Detection Response/agent/).
2. Install the required libraries:
   ```bash
   pip install -r requirements.txt
   ```
3. Start the unbuffered host auditor:
   ```bash
   python -u agent.py
   ```
   *The agent automatically initializes a local sandbox directory `agent/test_watch_dir/` to monitor file operations.*

### 3. React SOC Dashboard Configuration
1. Open a third terminal and navigate to [frontend/](file:///c:/Users/madde/OneDrive/Desktop/Ai Powered End-Point Detection Response/frontend/).
2. Install the Node packages:
   ```bash
   npm install
   ```
3. Start the Vite React app development server:
   ```bash
   npm run dev
   ```
4. Access the web console at `http://localhost:5173/`.

---

## Visual Verification (Walkthrough Telemetry)

### 1. Live SOC Dashboard Overview
The console monitors the active endpoints, tracking their heartbeats and logging incoming threat metrics:

![Live SOC Dashboard](file:///C:/Users/madde/.gemini/antigravity-ide/brain/df046934-3fb8-40f7-86ed-d26602a92510/ransomware_alert_verification_1784018620130.png)

### 2. Detected Process-Spawn Alert (`T1059`)
When the mock `excel.exe` spawned a shell child, the EDR agent captured the parent-child relationship:

![Process Spawn Alert](file:///C:/Users/madde/.gemini/antigravity-ide/brain/df046934-3fb8-40f7-86ed-d26602a92510/office_spawn_alert_1784018326199.png)

### 3. Mapped MITRE Coverage Heatmap
The matrix view highlights which tactics and techniques have active alerts:

![MITRE Coverage View](file:///C:/Users/madde/.gemini/antigravity-ide/brain/df046934-3fb8-40f7-86ed-d26602a92510/mitre_attack_coverage_1784019127357.png)

### 4. Correlated Threat-Chain Timeline
The backend correlates multiple events on a single machine, outputting a chain of attack metrics:

![Correlated Threat Chain](file:///C:/Users/madde/.gemini/antigravity-ide/brain/df046934-3fb8-40f7-86ed-d26602a92510/correlated_threat_chain_1784018678379.png)

---

## How I Tested This (Simulations)

We verified the agent's behavior-based detection using two host-level test scripts:

### Test 1: Office App Shell Spawn Simulation
* **Script**: [simulate_office_spawn.py](file:///c:/Users/madde/OneDrive/Desktop/Ai Powered End-Point Detection Response/agent/simulate_office_spawn.py)
* **Actions**: Duplicates the Python binary as `excel.exe` inside the agent folder, runs it, and tells the renamed binary to spawn a child `powershell.exe` process for 6 seconds.
* **Proved**: The agent's process monitor successfully parsed the parent-child process tree (`excel.exe` parent, `powershell.exe` child), classified it under MITRE `T1059`, and posted it to the database backend.

### Test 2: Ransomware Activity Simulation
* **Script**: [simulate_ransomware.py](file:///c:/Users/madde/OneDrive/Desktop/Ai Powered End-Point Detection Response/agent/simulate_ransomware.py)
* **Actions**: Creates 25 dummy files inside `agent/test_watch_dir/` and rapidly renames all 25 files to `.locked` within a 2-second window.
* **Proved**: The agent's custom file-system watcher detected the rapid modifications (exceeding the safety threshold), identified the behavior as ransomware, generated a **CRITICAL** alert mapped to MITRE `T1486`, and posted it.

---

## Limitations & Future Work

As a security prototype, EndpointSentinel operates with a few simplifications:
* **Single-Host Context**: The threat correlation engine groups alerts by host names. In production XDR environments, threat events are correlated across network assets, firewalls, and mail gateways.
* **Unencrypted Communications**: Agent-backend REST endpoints communicate over raw HTTP. Real-world agents leverage mutual TLS (mTLS) with payload signing keys to prevent spoofing.
* **Tamper Protection**: A malicious administrative process could easily terminate `agent.py`. Modern EDR systems utilize protected services, ELAM (Early Launch Anti-Malware) drivers, or kernel-level hooks to block tampering.
* **Fixed Correlation Window**: The correlation engine uses a hard-coded 60-second window. Advanced correlation engines deploy ML-driven timers and adaptive windows to catch slow-rolling attacks.

---

## Industry Context: Behavior-Based Detection

EndpointSentinel demonstrates the same **behavior-based detection philosophy** used in enterprise solutions like **Seqrite XDR** and Quick Heal's endpoint security products. Modern antivirus engines do not rely solely on static file signatures; instead, they audit the execution behavior (process relationships, rapid file renames, and startup persistence registry modifications). 

Seqrite XDR’s behavior-based engines have been independently **AV-TEST certified**, demonstrating 100% protection against complex APT-style attacks (emulating techniques from threat groups like APT18, Turla, and FIN6). By tracking the lineage and velocity of processes (e.g. chaining Office spawns to encrypted data outputs), behavior-based EDRs successfully stop zero-day exploits before encryption payloads complete.
