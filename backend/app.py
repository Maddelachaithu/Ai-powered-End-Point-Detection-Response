import os
import json
import sqlite3
from datetime import datetime, timedelta
from flask import Flask, request, jsonify
from flask_cors import CORS

app = Flask(__name__)
CORS(app)  # Enable CORS for frontend requests

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'database.db')

def get_db_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            severity TEXT NOT NULL,
            category TEXT NOT NULL,
            description TEXT NOT NULL,
            process_name TEXT,
            pid INTEGER,
            mitre_technique TEXT,
            host TEXT NOT NULL,
            raw_data TEXT
        )
    ''')
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS heartbeats (
            host TEXT PRIMARY KEY,
            last_seen TEXT NOT NULL
        )
    ''')
    conn.commit()
    conn.close()

# Initialize DB on start
init_db()

def escalate_severity(severity):
    levels = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    if severity not in levels:
        return severity
    idx = levels.index(severity)
    if idx < len(levels) - 1:
        return levels[idx + 1]
    return severity

def run_correlation_engine(new_alert):
    """
    Threat Chaining & Severity Escalation logic:
    - Check if there are other alerts on the same host within the last 60 seconds.
    - If a process (same host and process_name) has a prior alert, escalate its severity.
    - If we see specific sequences of different categories/techniques on the same host:
      e.g., persistence (T1547.001) or office spawn (T1059) followed by ransomware (T1486)
      or multiple alerts from different categories, create a CRITICAL 'threat_chain' alert.
    """
    host = new_alert.get('host')
    process_name = new_alert.get('process_name')
    pid = new_alert.get('pid')
    category = new_alert.get('category')
    severity = new_alert.get('severity')
    mitre_technique = new_alert.get('mitre_technique')
    timestamp_str = new_alert.get('timestamp')
    
    try:
        new_alert_time = datetime.strptime(timestamp_str, "%Y-%m-%d %H:%M:%S")
    except ValueError:
        new_alert_time = datetime.now()

    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Fetch alerts on the same host in the last 60 seconds
    time_limit = (new_alert_time - timedelta(seconds=60)).strftime("%Y-%m-%d %H:%M:%S")
    cursor.execute('''
        SELECT id, timestamp, severity, category, description, process_name, pid, mitre_technique, host
        FROM alerts
        WHERE host = ? AND timestamp >= ? AND id != ?
        ORDER BY timestamp ASC
    ''', (host, time_limit, new_alert.get('id', 0)))
    
    recent_alerts = cursor.fetchall()
    
    escalated_severity = severity
    correlate_triggered = False
    chain_description = ""
    chain_techniques = [mitre_technique] if mitre_technique else []
    
    # 1. Process-specific escalation
    process_alerts = [a for a in recent_alerts if a['process_name'] == process_name]
    if process_alerts:
        # Escalate severity level based on prior activity for this process
        for _ in range(len(process_alerts)):
            escalated_severity = escalate_severity(escalated_severity)
        
        # If severity changed, update the db for the new alert
        if escalated_severity != severity:
            cursor.execute('UPDATE alerts SET severity = ? WHERE id = ?', (escalated_severity, new_alert['id']))
            new_alert['severity'] = escalated_severity
            correlate_triggered = True
            chain_description = f"Severity escalated to {escalated_severity} due to repeated alerts for process {process_name} on {host}."

    # 2. Threat Chain Correlation: Detect complex multi-stage attacks on the same host
    # Let's map categories:
    # - registry_persistence (T1547.001)
    # - process_spawn / suspicious_execution (T1059)
    # - ransomware_activity / file_encryption (T1486)
    # - malware_hash / suspicious_download (T1204)
    categories_seen = {category}
    pids_seen = {pid} if pid else set()
    for alert in recent_alerts:
        categories_seen.add(alert['category'])
        if alert['pid']:
            pids_seen.add(alert['pid'])
        if alert['mitre_technique'] and alert['mitre_technique'] not in chain_techniques:
            chain_techniques.append(alert['mitre_technique'])

    # If we see multiple stages (e.g. >= 2 distinct categories on the same host in 60s)
    if len(categories_seen) >= 2:
        # Create a new correlated Threat Chain alert of CRITICAL severity
        chain_list = " -> ".join(categories_seen)
        tech_list = ", ".join(chain_techniques)
        
        correlated_desc = (
            f"CRITICAL Correlated Threat Chain detected on host '{host}'. "
            f"Multiple suspicious behaviors observed: [{chain_list}]. "
            f"Techniques involved: {tech_list}."
        )
        
        # Avoid creating duplicate chain alerts by checking if a threat chain with similar categories was created in the last 10 seconds
        ten_seconds_ago = (new_alert_time - timedelta(seconds=10)).strftime("%Y-%m-%d %H:%M:%S")
        cursor.execute('''
            SELECT id FROM alerts
            WHERE host = ? AND category = 'threat_chain' AND timestamp >= ?
        ''', (host, ten_seconds_ago))
        
        if not cursor.fetchone():
            cursor.execute('''
                INSERT INTO alerts (timestamp, severity, category, description, process_name, pid, mitre_technique, host, raw_data)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                new_alert_time.strftime("%Y-%m-%d %H:%M:%S"),
                "CRITICAL",
                "threat_chain",
                correlated_desc,
                process_name,
                pid,
                "T1059, T1486, T1547.001" if len(chain_techniques) > 1 else (mitre_technique or "T1047"),
                host,
                json.dumps({"correlated_alerts_count": len(recent_alerts) + 1, "alert_ids": [a['id'] for a in recent_alerts] + [new_alert['id']]})
            ))
            
    conn.commit()
    conn.close()

@app.route('/api/alerts', methods=['POST'])
def add_alert():
    data = request.json
    if not data:
        return jsonify({"error": "No data provided"}), 400
        
    timestamp = data.get('timestamp') or datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    severity = data.get('severity') or "LOW"
    category = data.get('category') or "general"
    description = data.get('description') or ""
    process_name = data.get('process_name')
    pid = data.get('pid')
    mitre_technique = data.get('mitre_technique')
    host = data.get('host') or "unknown-host"
    raw_data = data.get('raw_data') or {}

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('''
        INSERT INTO alerts (timestamp, severity, category, description, process_name, pid, mitre_technique, host, raw_data)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    ''', (
        timestamp,
        severity,
        category,
        description,
        process_name,
        pid,
        mitre_technique,
        host,
        json.dumps(raw_data)
    ))
    alert_id = cursor.lastrowid
    conn.commit()
    conn.close()
    
    new_alert_record = {
        "id": alert_id,
        "timestamp": timestamp,
        "severity": severity,
        "category": category,
        "description": description,
        "process_name": process_name,
        "pid": pid,
        "mitre_technique": mitre_technique,
        "host": host,
        "raw_data": raw_data
    }
    
    # Run the correlation engine asynchronously (conceptually) or synchronously for this prototype
    run_correlation_engine(new_alert_record)

    return jsonify({"success": True, "alert_id": alert_id}), 201

@app.route('/api/alerts', methods=['GET'])
def get_alerts():
    severity_filter = request.args.get('severity')
    date_filter = request.args.get('date') # Expected format: YYYY-MM-DD
    host_filter = request.args.get('host')

    query = 'SELECT * FROM alerts WHERE 1=1'
    params = []

    if severity_filter:
        query += ' AND severity = ?'
        params.append(severity_filter.upper())
    if date_filter:
        query += ' AND timestamp LIKE ?'
        params.append(f"{date_filter}%")
    if host_filter:
        query += ' AND host = ?'
        params.append(host_filter)

    query += ' ORDER BY timestamp DESC'

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(query, params)
    rows = cursor.fetchall()
    conn.close()

    alerts_list = []
    for r in rows:
        try:
            raw_parsed = json.loads(r['raw_data']) if r['raw_data'] else {}
        except Exception:
            raw_parsed = r['raw_data']
            
        alerts_list.append({
            "id": r['id'],
            "timestamp": r['timestamp'],
            "severity": r['severity'],
            "category": r['category'],
            "description": r['description'],
            "process_name": r['process_name'],
            "pid": r['pid'],
            "mitre_technique": r['mitre_technique'],
            "host": r['host'],
            "raw_data": raw_parsed
        })

    return jsonify(alerts_list)

@app.route('/api/alerts/<int:alert_id>', methods=['GET'])
def get_alert_detail(alert_id):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM alerts WHERE id = ?', (alert_id,))
    r = cursor.fetchone()
    conn.close()

    if not r:
        return jsonify({"error": "Alert not found"}), 404

    try:
        raw_parsed = json.loads(r['raw_data']) if r['raw_data'] else {}
    except Exception:
        raw_parsed = r['raw_data']

    # MITRE ATT&CK Info helper
    mitre_info = {}
    if r['mitre_technique']:
        tech_id = r['mitre_technique']
        if "T1486" in tech_id:
            mitre_info = {
                "name": "Data Encrypted for Impact (Ransomware)",
                "description": "Adversaries may encrypt data on target systems or on shared network drives to interrupt availability of system and network resources."
            }
        elif "T1547.001" in tech_id:
            mitre_info = {
                "name": "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder",
                "description": "Adversaries may achieve persistence by adding programs to a startup folder or referencing them with Registry Run keys."
            }
        elif "T1059" in tech_id:
            mitre_info = {
                "name": "Command and Scripting Interpreter",
                "description": "Adversaries may abuse command and script interpreters to execute commands, scripts, or binaries."
            }
        elif "T1204" in tech_id:
            mitre_info = {
                "name": "User Execution",
                "description": "Adversaries may rely on the actions of a user, such as opening a malicious executable or document, to gain execution."
            }
        else:
            mitre_info = {
                "name": f"Technique {tech_id}",
                "description": "MITRE ATT&CK technique detected on endpoint."
            }

    return jsonify({
        "id": r['id'],
        "timestamp": r['timestamp'],
        "severity": r['severity'],
        "category": r['category'],
        "description": r['description'],
        "process_name": r['process_name'],
        "pid": r['pid'],
        "mitre_technique": r['mitre_technique'],
        "mitre_info": mitre_info,
        "host": r['host'],
        "raw_data": raw_parsed
    })

@app.route('/api/heartbeat', methods=['POST'])
def post_heartbeat():
    data = request.json
    if not data or not data.get('host'):
        return jsonify({"error": "No host specified"}), 400

    host = data.get('host')
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('''
        INSERT OR REPLACE INTO heartbeats (host, last_seen)
        VALUES (?, ?)
    ''', (host, timestamp))
    conn.commit()
    conn.close()

    return jsonify({"success": True})

@app.route('/api/system-status', methods=['GET'])
def get_system_status():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM heartbeats')
    rows = cursor.fetchall()
    conn.close()

    status_list = []
    now = datetime.now()
    for r in rows:
        last_seen_str = r['last_seen']
        try:
            last_seen_dt = datetime.strptime(last_seen_str, "%Y-%m-%d %H:%M:%S")
            # If seen in last 30 seconds, agent is online
            status = "online" if (now - last_seen_dt).total_seconds() < 30 else "offline"
        except ValueError:
            status = "offline"
            
        status_list.append({
            "host": r['host'],
            "last_seen": last_seen_str,
            "status": status
        })

    return jsonify(status_list)

@app.route('/api/stats', methods=['GET'])
def get_stats():
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Counts by severity
    cursor.execute('SELECT severity, COUNT(*) as count FROM alerts GROUP BY severity')
    severity_rows = cursor.fetchall()
    
    # Total count
    cursor.execute('SELECT COUNT(*) as total FROM alerts')
    total_alerts = cursor.fetchone()['total']
    
    # Online agents count
    cursor.execute('SELECT last_seen FROM heartbeats')
    heartbeat_rows = cursor.fetchall()
    
    conn.close()

    severities = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
    for r in severity_rows:
        sev = r['severity'].upper()
        if sev in severities:
            severities[sev] = r['count']

    now = datetime.now()
    online_count = 0
    for hb in heartbeat_rows:
        try:
            last_seen_dt = datetime.strptime(hb['last_seen'], "%Y-%m-%d %H:%M:%S")
            if (now - last_seen_dt).total_seconds() < 30:
                online_count += 1
        except ValueError:
            pass

    return jsonify({
        "total_alerts": total_alerts,
        "severities": severities,
        "online_agents": online_count
    })

if __name__ == '__main__':
    app.run(debug=True, port=5000, use_reloader=False)
