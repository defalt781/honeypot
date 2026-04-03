from scapy.all import sniff, IP, TCP, UDP
from logger.logger import HoneypotLogger
import threading

logger = HoneypotLogger('PCAP_Capture')

class NetworkCapture:
    def __init__(self, interface=None, bpf_filter="tcp port 2121 or tcp port 2222 or tcp port 8080"):
        self.interface = interface
        self.bpf_filter = bpf_filter
        self.thread = None
        self.running = False
        
    def process_packet(self, packet):
        if IP in packet:
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
            
            if TCP in packet:
                src_port = packet[TCP].sport
                dst_port = packet[TCP].dport
                flags = packet[TCP].flags
                
                # Basic logging of SYN packets (could be port scans)
                if flags == 'S':
                     logger.info(f"SYN Packet (Scan attempt?): {src_ip}:{src_port} -> {dst_ip}:{dst_port}")
                     
            elif UDP in packet:
                src_port = packet[UDP].sport
                dst_port = packet[UDP].dport
                logger.info(f"UDP Packet: {src_ip}:{src_port} -> {dst_ip}:{dst_port}")

    def start_capture(self):
        logger.info(f"Starting PCAP capture. Filter: {self.bpf_filter}")
        sniff(iface=self.interface, filter=self.bpf_filter, prn=self.process_packet, store=False)

    def start(self):
        self.running = True
        self.thread = threading.Thread(target=self.start_capture)
        self.thread.daemon = True
        self.thread.start()

    def stop(self):
        # Scapy sniff doesn't have a clean stop mechanism in older versions without custom stop_filters,
        # but since it's a daemon thread, it will die on program exit.
        self.running = False

if __name__ == '__main__':
    capture = NetworkCapture()
    capture.start()
    try:
        while True:
            pass
    except KeyboardInterrupt:
        pass
