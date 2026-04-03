import socket
import threading
from logger.logger import HoneypotLogger

logger = HoneypotLogger('FTP_Service')

class FTPHoneypot:
    def __init__(self, host='0.0.0.0', port=2121):
        self.host = host
        self.port = port
        
    def handle_client(self, client_socket, addr):
        ip, port = addr
        logger.log_connection(ip, port, "Connected to FTP")
        try:
            # Send fake vsFTPd banner
            client_socket.send(b"220 (vsFTPd 3.0.3)\r\n")
            
            while True:
                data = client_socket.recv(1024)
                if not data:
                    break
                
                command = data.decode('utf-8').strip()
                logger.log_payload(ip, port, command)
                
                parts = command.split(' ')
                cmd = parts[0].upper()
                
                if cmd == 'USER':
                    self.username = parts[1] if len(parts) > 1 else ''
                    client_socket.send(b"331 Please specify the password.\r\n")
                elif cmd == 'PASS':
                    password = parts[1] if len(parts) > 1 else ''
                    logger.log_attempt(ip, self.username, password)
                    client_socket.send(b"530 Login incorrect.\r\n")
                elif cmd == 'QUIT':
                    client_socket.send(b"221 Goodbye.\r\n")
                    break
                else:
                    client_socket.send(b"500 Unknown command.\r\n")
                    
        except Exception as e:
             logger.error(f"Error handling FTP client {ip}: {e}")
        finally:
            client_socket.close()

    def start(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind((self.host, self.port))
        server.listen(5)
        logger.info(f"FTP Honeypot listening on {self.host}:{self.port}")
        
        try:
            while True:
                client, addr = server.accept()
                client_thread = threading.Thread(target=self.handle_client, args=(client, addr))
                client_thread.daemon = True
                client_thread.start()
        except KeyboardInterrupt:
            logger.info("FTP Honeypot shutting down.")
            server.close()

if __name__ == '__main__':
    from utils.db import init_db
    init_db()
    FTPHoneypot().start()
