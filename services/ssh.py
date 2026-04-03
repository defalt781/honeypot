import paramiko
import paramiko.rsakey
import threading
import sys
import socket
import os
from logger.logger import HoneypotLogger

logger = HoneypotLogger('SSH_Service')

HOST_KEY_FILE = 'server.rsa'
if not os.path.exists(HOST_KEY_FILE):
    # Generate RSA key for the SSH server if it doesn't exist
    key = paramiko.RSAKey.generate(2048)
    key.write_private_key_file(HOST_KEY_FILE)

host_key = paramiko.RSAKey(filename=HOST_KEY_FILE)

class SSHServerInterface(paramiko.ServerInterface):
    def __init__(self, ip, port):
        self.ip = ip
        self.port = port
        self.event = threading.Event()

    def check_channel_request(self, kind, chanid):
        if kind == 'session':
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_auth_password(self, username, password):
        # We always deny login to keep it low interaction, but we log the attempt
        logger.log_attempt(self.ip, username, password)
        return paramiko.AUTH_FAILED

    def get_allowed_auths(self, username):
        return 'password'

    def check_channel_shell_request(self, channel):
        self.event.set()
        return True

    def check_channel_pty_request(self, channel, term, width, height, pixelwidth, pixelheight, modes):
        return True

def handle_ssh_connection(client_socket, addr):
    ip, port = addr
    logger.log_connection(ip, port, "SSH Connection initiated")
    try:
        transport = paramiko.Transport(client_socket)
        # Custom OpenSSH banner to appear realistic
        transport.local_version = 'SSH-2.0-OpenSSH_8.4p1 Debian-5'
        
        transport.add_server_key(host_key)
        server = SSHServerInterface(ip, port)
        try:
            transport.start_server(server=server)
        except paramiko.SSHException:
            return

        # Wait for auth
        chan = transport.accept(20)
        if chan is None:
            return

    except Exception as e:
        logger.error(f"Error handling SSH connection from {ip}: {e}")
    finally:
        try:
            transport.close()
        except:
            pass

class SSHHoneypot:
    def __init__(self, host='0.0.0.0', port=2222):
        self.host = host
        self.port = port

    def start(self):
        server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server_socket.bind((self.host, self.port))
        server_socket.listen(100)
        logger.info(f"SSH Honeypot listening on {self.host}:{self.port}")

        try:
            while True:
                client_socket, addr = server_socket.accept()
                t = threading.Thread(target=handle_ssh_connection, args=(client_socket, addr))
                t.daemon = True
                t.start()
        except KeyboardInterrupt:
            logger.info("SSH Honeypot shutting down.")
            server_socket.close()

if __name__ == '__main__':
    from utils.db import init_db
    init_db()
    SSHHoneypot().start()
