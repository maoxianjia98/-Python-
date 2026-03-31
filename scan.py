import socket
import threading
import time

class VulnerabilityScanner:
    def __init__(self):
        self.open_ports = []
        self.services = {}
        self.vulnerabilities = []
    
    def scan_ports(self, target_ip, start_port=1, end_port=1024, timeout=1):
        self.open_ports = []
        threads = []
        
        def scan_port(port):
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(timeout)
                result = sock.connect_ex((target_ip, port))
                if result == 0:
                    self.open_ports.append(port)
                sock.close()
            except Exception as e:
                pass
        
        for port in range(start_port, end_port + 1):
            thread = threading.Thread(target=scan_port, args=(port,))
            threads.append(thread)
            thread.start()
        
        for thread in threads:
            thread.join()
        
        return self.open_ports
    
    def identify_services(self, target_ip):
        self.services = {}
        common_ports = {
            20: 'FTP (数据)',
            21: 'FTP (控制)',
            22: 'SSH',
            23: 'Telnet',
            25: 'SMTP',
            53: 'DNS',
            80: 'HTTP',
            443: 'HTTPS',
            110: 'POP3',
            143: 'IMAP',
            3306: 'MySQL',
            3389: 'RDP',
            8080: 'HTTP 代理'
        }
        
        for port in self.open_ports:
            if port in common_ports:
                self.services[port] = common_ports[port]
            else:
                self.services[port] = '未知服务'
        
        return self.services
    
    def detect_vulnerabilities(self, target_ip):
        self.vulnerabilities = []
        
        # 简单的漏洞检测逻辑
        for port, service in self.services.items():
            if port == 22:
                self.vulnerabilities.append({
                    'port': port,
                    'service': service,
                    'vulnerability': 'SSH弱密码',
                    'severity': '中'
                })
            elif port == 23:
                self.vulnerabilities.append({
                    'port': port,
                    'service': service,
                    'vulnerability': 'Telnet未加密',
                    'severity': '高'
                })
            elif port == 80:
                self.vulnerabilities.append({
                    'port': port,
                    'service': service,
                    'vulnerability': 'HTTP弱配置',
                    'severity': '低'
                })
            elif port == 3306:
                self.vulnerabilities.append({
                    'port': port,
                    'service': service,
                    'vulnerability': 'MySQL远程访问',
                    'severity': '高'
                })
        
        return self.vulnerabilities
    
    def scan(self, target_ip):
        start_time = time.time()
        
        # 扫描端口
        self.scan_ports(target_ip)
        
        # 识别服务
        self.identify_services(target_ip)
        
        # 检测漏洞
        self.detect_vulnerabilities(target_ip)
        
        end_time = time.time()
        
        return {
            'target_ip': target_ip,
            'scan_time': end_time - start_time,
            'open_ports': self.open_ports,
            'services': self.services,
            'vulnerabilities': self.vulnerabilities
        }
