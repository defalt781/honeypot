import threading
import time
import sqlite3
from collections import defaultdict
import json
from logger.logger import record_alert
from utils.db import DB_PATH

class AnalysisEngine:
    def __init__(self, check_interval=10):
        self.check_interval = check_interval
        self.running = False
        self.analyzed_event_ids = set()

    def get_new_events(self):
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        
        # We fetch all events because we want to see the whole picture,
        # but in a real app, we'd only fetch unanalyzed ones or within a timeframe.
        # For simplicity, let's fetch events from the last 15 minutes.
        cursor.execute("SELECT id, timestamp, service, src_ip, action, data FROM logs WHERE timestamp >= datetime('now', '-15 minutes')")
        rows = cursor.fetchall()
        conn.close()
        return rows

    def analyze(self):
        events = self.get_new_events()
        
        # Group events by IP
        ip_events = defaultdict(list)
        for row in events:
            event_id, ts, service, ip, action, data = row
            ip_events[ip].append({
                'id': event_id,
                'timestamp': ts,
                'service': service,
                'action': action,
                'data': data
            })

        for ip, evt_list in ip_events.items():
            score = 0
            risk_level = "Low"
            flags = []

            # 1. Behavior Analysis: Brute Force Detection
            login_attempts = [e for e in evt_list if e['action'] == 'LOGIN_ATTEMPT']
            if len(login_attempts) > 5:
                score += 3
                flags.append(f"Brute force detected ({len(login_attempts)} attempts)")

            # 2. Scanner Detection: Visited multiple services
            services_hit = set(e['service'] for e in evt_list)
            if len(services_hit) > 1:
                score += 2
                flags.append(f"Port scanning detected (Hit {len(services_hit)} services)")

            # 3. Exploit Attempts in Payloads
            payloads = [e for e in evt_list if e['action'] == 'PAYLOAD']
            exploit_keywords = ['cmd=', '../', 'bash', 'eval', 'whoami', 'wget', 'curl']
            
            exploit_found = False
            for p in payloads:
                data_str = str(p['data']).lower()
                for keyword in exploit_keywords:
                    if keyword in data_str:
                        score += 5
                        flags.append(f"Exploit payload detected (Matched: {keyword})")
                        exploit_found = True
                        break
                        
            # Determine Risk Level
            if score >= 5:
                risk_level = "High"
            elif score >= 3:
                risk_level = "Medium"
            elif score > 0:
                risk_level = "Low"
                
            # If flagged, generate an alert (only if we haven't alerted for this exact state recently to avoid spam)
            # A simple way to avoid spam: only alert if score is High and we haven't alerted in the last 5 mins
            if score > 0:
                self.trigger_alert_if_needed(ip, risk_level, score, ", ".join(flags))

    def trigger_alert_if_needed(self, ip, risk_level, score, description):
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        # Check an alert for this IP in the last 2 minutes
        cursor.execute("SELECT id FROM alerts WHERE src_ip=? AND timestamp >= datetime('now', '-2 minutes')", (ip,))
        if not cursor.fetchone():
             record_alert(ip, risk_level, score, description)
        conn.close()

    def run(self):
        while self.running:
            self.analyze()
            time.sleep(self.check_interval)

    def start(self):
        self.running = True
        t = threading.Thread(target=self.run)
        t.daemon = True
        t.start()

    def stop(self):
        self.running = False
