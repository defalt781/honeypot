import customtkinter as ctk
import threading
import time
import os
import webbrowser
from tkinter import messagebox
from services.ftp import FTPHoneypot
from services.http_server import start_http_honeypot
from services.ssh import SSHHoneypot
from pcap.capture import NetworkCapture
from analysis.engine import AnalysisEngine
from utils.db import init_db, get_logs, get_alerts
from reports.report import generate_html_report, generate_report

# Black, Gold, Red Theme Colors
BG_COLOR = "#0D0D0D"
FG_COLOR = "#1A1A1A"
TEXT_COLOR = "#FFFFFF"
GOLD = "#FFD700"
RED = "#FF0000"
DARK_RED = "#8B0000"
ACCENT_COLOR = "#D4AF37"

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("dark-blue")

class HoneypotGUI(ctk.CTk):
    def __init__(self):
        super().__init__()

        self.title("🛡️ Advanced Honeypot Simulator (Low Interaction)")
        self.geometry("1100x700")
        self.configure(bg=BG_COLOR)

        init_db()
        self.services_running = False

        self.engine = AnalysisEngine()
        self.pcap = NetworkCapture()
        self.ftp = FTPHoneypot()
        self.ssh = SSHHoneypot()

        self.setup_ui()
        self.update_data_loop()

    def setup_ui(self):
        # Top Header
        self.header = ctk.CTkFrame(self, fg_color=BG_COLOR, corner_radius=0)
        self.header.pack(fill="x", pady=10)
        
        self.title_lbl = ctk.CTkLabel(self.header, text="HONEYPOT DECEPTION & ANALYSIS SYSTEM", font=ctk.CTkFont(size=24, weight="bold"), text_color=GOLD)
        self.title_lbl.pack()

        # Main Layout
        self.main_frame = ctk.CTkFrame(self, fg_color=BG_COLOR)
        self.main_frame.pack(fill="both", expand=True, padx=20, pady=10)

        # Left Panel (Controls & Status)
        self.left_panel = ctk.CTkFrame(self.main_frame, width=300, fg_color=FG_COLOR, border_color=GOLD, border_width=2)
        self.left_panel.pack(side="left", fill="y", padx=10)

        self.status_lbl = ctk.CTkLabel(self.left_panel, text="SYSTEM STATUS: OFFLINE", font=ctk.CTkFont(size=16, weight="bold"), text_color=RED)
        self.status_lbl.pack(pady=20)

        self.btn_start = ctk.CTkButton(self.left_panel, text="Start Services", fg_color=DARK_RED, hover_color=RED, text_color=GOLD, command=self.start_system)
        self.btn_start.pack(pady=10, padx=20, fill="x")

        self.btn_stop = ctk.CTkButton(self.left_panel, text="Stop Services", fg_color=FG_COLOR, border_color=RED, border_width=1, hover_color=DARK_RED, text_color=TEXT_COLOR, command=self.stop_system, state="disabled")
        self.btn_stop.pack(pady=10, padx=20, fill="x")

        self.report_entry = ctk.CTkEntry(self.left_panel, placeholder_text="Enter IP for Report", border_color=GOLD)
        self.report_entry.pack(pady=(40, 10), padx=20, fill="x")

        self.btn_report = ctk.CTkButton(self.left_panel, text="Generate HTML Report", fg_color=GOLD, hover_color=ACCENT_COLOR, text_color=BG_COLOR, command=self.generate_report)
        self.btn_report.pack(pady=10, padx=20, fill="x")

        # Right Panel (Logs & Alerts)
        self.right_panel = ctk.CTkFrame(self.main_frame, fg_color=BG_COLOR)
        self.right_panel.pack(side="right", fill="both", expand=True)

        # Alerts Section
        self.alerts_lbl = ctk.CTkLabel(self.right_panel, text="🔥 HIGH RISK ALERTS", font=ctk.CTkFont(size=16, weight="bold"), text_color=RED)
        self.alerts_lbl.pack(anchor="w")

        self.alerts_text = ctk.CTkTextbox(self.right_panel, height=200, fg_color=FG_COLOR, text_color=GOLD, border_color=RED, border_width=1)
        self.alerts_text.pack(fill="x", pady=10)

        # Connection Logs Section
        self.logs_lbl = ctk.CTkLabel(self.right_panel, text="📡 CONNECTION & PAYLOAD LOGS", font=ctk.CTkFont(size=16, weight="bold"), text_color=GOLD)
        self.logs_lbl.pack(anchor="w")

        self.logs_text = ctk.CTkTextbox(self.right_panel, fg_color=FG_COLOR, text_color=TEXT_COLOR, border_color=GOLD, border_width=1)
        self.logs_text.pack(fill="both", expand=True, pady=10)

    def start_system(self):
        if not self.services_running:
            self.services_running = True
            self.status_lbl.configure(text="SYSTEM STATUS: ONLINE", text_color=GOLD)
            self.btn_start.configure(state="disabled")
            self.btn_stop.configure(state="normal")
            
            # Start threads for services
            threading.Thread(target=self.ftp.start, daemon=True).start()
            threading.Thread(target=start_http_honeypot, daemon=True).start()
            threading.Thread(target=self.ssh.start, daemon=True).start()
            
            self.pcap.start()
            self.engine.start()

    def stop_system(self):
        if self.services_running:
             # Real stopping would require more complex socket handling to tear down smoothly,
             # but we can shut down the analysis and pcap and indicate stopped status
             self.services_running = False
             self.engine.stop()
             self.pcap.stop()
             self.status_lbl.configure(text="SYSTEM STATUS: OFFLINE", text_color=RED)
             self.btn_start.configure(state="normal")
             self.btn_stop.configure(state="disabled")
             # Note: For full realism the threads for sockets would need a shutdown event,
             # but closing the app handles total teardown.

    def generate_report(self):
        ip = self.report_entry.get().strip()
        if not ip:
            messagebox.showerror("Error", "Please enter an IP address")
            return
            
        html_content = generate_html_report(ip)
        
        # Add timestamp to filename to avoid overwriting previous reports for the same IP
        from datetime import datetime
        timestamp_str = datetime.now().strftime("%Y%m%d_%H%M%S")
        report_path = os.path.abspath(f"report_{ip.replace('.', '_')}_{timestamp_str}.html")
        
        with open(report_path, "w", encoding='utf-8') as f:
            f.write(html_content)
            
        webbrowser.open('file://' + report_path)

    def update_data_loop(self):
        # Only update GUI if window exists
        if self.winfo_exists():
            self.refresh_logs()
            self.refresh_alerts()
            self.after(5000, self.update_data_loop) # repeat every 5 seconds

    def refresh_logs(self):
        logs = get_logs(limit=30)
        self.logs_text.configure(state="normal")
        self.logs_text.delete("1.0", "end")
        for log in reversed(logs):
             ts, svc, ip, action, data = log
             self.logs_text.insert("end", f"[{ts}] {svc} | {ip} | {action} | {str(data)[:100]}\n")
        self.logs_text.configure(state="disabled")
        self.logs_text.see("end")

    def refresh_alerts(self):
        alerts = get_alerts(limit=10)
        self.alerts_text.configure(state="normal")
        self.alerts_text.delete("1.0", "end")
        for alert in reversed(alerts):
             ts, ip, risk, score, desc = alert
             line = f"[{ts}] IP: {ip} | Risk: {risk} | Score: {score}\n  -> {desc}\n\n"
             self.alerts_text.insert("end", line)
        self.alerts_text.configure(state="disabled")
        self.alerts_text.see("end")

if __name__ == "__main__":
    app = HoneypotGUI()
    app.mainloop()
