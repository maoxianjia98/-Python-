from scapy.all import sniff, IP, TCP, UDP, ICMP
import threading
import time

class TrafficCapture:
    def __init__(self):
        self.captured_packets = []
        self.is_capturing = False
        self.capture_thread = None
    
    def packet_handler(self, packet):
        if IP in packet:
            ip_layer = packet[IP]
            source_ip = ip_layer.src
            destination_ip = ip_layer.dst
            protocol = ip_layer.proto
            
            if TCP in packet:
                tcp_layer = packet[TCP]
                source_port = tcp_layer.sport
                destination_port = tcp_layer.dport
                protocol_name = 'TCP'
            elif UDP in packet:
                udp_layer = packet[UDP]
                source_port = udp_layer.sport
                destination_port = udp_layer.dport
                protocol_name = 'UDP'
            elif ICMP in packet:
                source_port = 0
                destination_port = 0
                protocol_name = 'ICMP'
            else:
                source_port = 0
                destination_port = 0
                protocol_name = '其他'
            
            packet_size = len(packet)
            timestamp = time.time()
            
            packet_info = {
                'source_ip': source_ip,
                'destination_ip': destination_ip,
                'source_port': source_port,
                'destination_port': destination_port,
                'protocol': protocol_name,
                'packet_size': packet_size,
                'timestamp': timestamp
            }
            
            self.captured_packets.append(packet_info)
            if len(self.captured_packets) > 1000:
                self.captured_packets.pop(0)
    
    def start_capture(self):
        self.is_capturing = True
        self.capture_thread = threading.Thread(target=self._capture_loop)
        self.capture_thread.daemon = True
        self.capture_thread.start()
    
    def _capture_loop(self):
        sniff(prn=self.packet_handler, store=False, stop_filter=lambda x: not self.is_capturing)
    
    def stop_capture(self):
        self.is_capturing = False
        if self.capture_thread:
            self.capture_thread.join(timeout=1)
    
    def get_captured_packets(self):
        return self.captured_packets
