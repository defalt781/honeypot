import requests
import socket
import time
import os

print("Starting honeypot simulation tests...")

# 1. HTTP Exploit Test
print("Testing HTTP Exploit...")
try:
    requests.get("http://127.0.0.1:8080/index.php?cmd=whoami")
    requests.post("http://127.0.0.1:8080/login", data={"username": "admin", "password": "password123"})
except Exception as e:
    print("HTTP test failed:", e)

time.sleep(1)

# 2. FTP Brute Force Test
print("Testing FTP Brute Force...")
try:
    for i in range(6):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.connect(('127.0.0.1', 2121))
        s.recv(1024)
        s.send(b"USER admin\r\n")
        s.recv(1024)
        s.send(b"PASS 12345\r\n")
        s.recv(1024)
        s.close()
except Exception as e:
    print("FTP test failed:", e)
    
time.sleep(1)

# 3. SSH Connection Test
print("Testing SSH Connection...")
try:
    import paramiko
    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        ssh.connect('127.0.0.1', port=2222, username='root', password='password')
    except:
        pass
except Exception as e:
    print("SSH test failed:", e)

print("Tests finished. Check the UI or logs for the alerts.")
