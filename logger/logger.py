import logging
import json
import os
from utils.db import log_event, log_credential, log_alert

LOG_DIR = 'logs'
if not os.path.exists(LOG_DIR):
    os.makedirs(LOG_DIR)

# Configure file logger for raw debug/info
logging.basicConfig(
    filename=f'{LOG_DIR}/honeypot.log',
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
console_handler = logging.StreamHandler()
console_handler.setLevel(logging.INFO)
logging.getLogger('').addHandler(console_handler)

class HoneypotLogger:
    def __init__(self, service_name):
        self.service_name = service_name
        self.logger = logging.getLogger(service_name)

    def log_connection(self, ip, port, data=None):
        """Log general connection payload"""
        self.logger.info(f"Connection from {ip}:{port} - Data: {data}")
        log_event(self.service_name, ip, port, "CONNECTION", data or "")

    def log_attempt(self, ip, username, password):
        """Log brute force / login attempt"""
        self.logger.warning(f"Login attempt from {ip} - User: {username}, Pass: {password}")
        log_credential(self.service_name, ip, username, password)
        # Also log as event for analysis
        log_event(self.service_name, ip, 0, "LOGIN_ATTEMPT", {"username": username, "password": password})

    def log_payload(self, ip, port, payload):
        """Log exploit payload or commands sent after connect"""
        self.logger.warning(f"Payload from {ip}:{port} - {payload}")
        log_event(self.service_name, ip, port, "PAYLOAD", payload)
        
    def info(self, message):
        self.logger.info(message)
        
    def error(self, message):
        self.logger.error(message)

# Global Alert Logger
def record_alert(ip, risk_level, score, description):
    logging.getLogger('AlertEngine').error(f"ALERT: IP={ip} Risk={risk_level} Score={score} Desc={description}")
    log_alert(ip, risk_level, score, description)
