import sqlite3
import os
import json

DB_PATH = 'honeypot_data.db'

def init_db():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    # Logs table for general connections and events
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            service TEXT,
            src_ip TEXT,
            src_port INTEGER,
            action TEXT,
            data TEXT
        )
    ''')

    # Credentials table specifically for logins (ssh, ftp, http)
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS credentials (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            service TEXT,
            src_ip TEXT,
            username TEXT,
            password TEXT
        )
    ''')

    # Threat Analysis Alerts
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            src_ip TEXT,
            risk_level TEXT,
            score INTEGER,
            description TEXT
        )
    ''')

    conn.commit()
    conn.close()

def log_event(service, src_ip, src_port, action, data):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    data_str = json.dumps(data) if isinstance(data, dict) else str(data)
    cursor.execute('INSERT INTO logs (service, src_ip, src_port, action, data) VALUES (?, ?, ?, ?, ?)',
                   (service, src_ip, src_port, action, data_str))
    conn.commit()
    conn.close()

def log_credential(service, src_ip, username, password):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute('INSERT INTO credentials (service, src_ip, username, password) VALUES (?, ?, ?, ?)',
                   (service, src_ip, username, password))
    conn.commit()
    conn.close()

def log_alert(src_ip, risk_level, score, description):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute('INSERT INTO alerts (src_ip, risk_level, score, description) VALUES (?, ?, ?, ?)',
                   (src_ip, risk_level, score, description))
    conn.commit()
    conn.close()

def get_logs(limit=100):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute('SELECT timestamp, service, src_ip, action, data FROM logs ORDER BY timestamp DESC LIMIT ?', (limit,))
    rows = cursor.fetchall()
    conn.close()
    return rows

def get_alerts(limit=50):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute('SELECT timestamp, src_ip, risk_level, score, description FROM alerts ORDER BY timestamp DESC LIMIT ?', (limit,))
    rows = cursor.fetchall()
    conn.close()
    return rows
