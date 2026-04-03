import sqlite3
import json
from utils.db import DB_PATH

def generate_report(ip):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    # Get all logs for this IP
    cursor.execute("SELECT service, action, data, timestamp FROM logs WHERE src_ip=? ORDER BY timestamp ASC", (ip,))
    logs = cursor.fetchall()
    
    if not logs:
        conn.close()
        return {"error": "No data found for this IP"}
        
    services_targeted = list(set(log[0] for log in logs))
    attempts = len(logs)
    
    payloads = []
    login_attempts = []
    
    for log in logs:
        service, action, data, ts = log
        if action == 'PAYLOAD':
            payloads.append(f"[{ts}] {service}: {data}")
        elif action == 'LOGIN_ATTEMPT':
            try:
                # Try to parse json if it is one
                d = json.loads(data)
                login_attempts.append(f"[{ts}] {service} - U:{d.get('username')} P:{d.get('password')}")
            except:
                login_attempts.append(f"[{ts}] {service} - {data}")

    # Get Alerts
    cursor.execute("SELECT risk_level, score, description, timestamp FROM alerts WHERE src_ip=? ORDER BY timestamp DESC LIMIT 1", (ip,))
    alert = cursor.fetchone()
    
    risk = "unknown"
    score = 0
    desc = []
    if alert:
        risk, score, desc, ts = alert
        
    conn.close()
    
    report = {
        "attacker_ip": ip,
        "services_targeted": services_targeted,
        "attempts": attempts,
        "risk": risk,
        "threat_score": score,
        "analysis": desc,
        "payloads_captured": payloads[:10], # limit to 10 for brevity in report
        "credentials_tried": login_attempts[:10]
    }
    
    return report

def generate_html_report(ip):
    data = generate_report(ip)
    if "error" in data:
        return f"<h1>Error: {data['error']}</h1>"
        
    html = f"""
    <html>
    <head><title>Threat Report: {ip}</title>
    <style>
        body {{ font-family: Arial, sans-serif; background-color: #f4f4f4; color: #333; }}
        .header {{ background-color: #b30000; color: white; padding: 10px; }}
        .content {{ padding: 20px; }}
        .card {{ background: white; margin-bottom: 20px; padding: 15px; border-left: 5px solid #ffcc00; box-shadow: 0 2px 5px rgba(0,0,0,0.1); }}
        h1, h2, h3 {{ color: #b30000; }}
        pre {{ background: #eee; padding: 10px; border-radius: 5px; }}
    </style>
    </head>
    <body>
        <div class="header">
            <h2>Honeypot Threat Report - {ip}</h2>
        </div>
        <div class="content">
            <div class="card">
                <h3>Summary</h3>
                <p><strong>Risk Level:</strong> {data['risk'].upper()} (Score: {data['threat_score']})</p>
                <p><strong>Total Attempts:</strong> {data['attempts']}</p>
                <p><strong>Services Targeted:</strong> {', '.join(data['services_targeted'])}</p>
                <p><strong>Analysis:</strong> {data['analysis']}</p>
            </div>
            
            <div class="card">
                <h3>Payloads Captured</h3>
                <pre>{chr(10).join(data['payloads_captured']) if data['payloads_captured'] else 'None'}</pre>
            </div>
            
            <div class="card">
                <h3>Credentials Tried</h3>
                <pre>{chr(10).join(data['credentials_tried']) if data['credentials_tried'] else 'None'}</pre>
            </div>
        </div>
    </body>
    </html>
    """
    return html
