import numpy as np
from collections import defaultdict
import time

class TrafficAnalyzer:
    def __init__(self):
        self.packet_stats = defaultdict(lambda: {
            'count': 0,
            'total_size': 0,
            'last_seen': 0
        })
        self.protocol_stats = defaultdict(lambda: {
            'count': 0,
            'total_size': 0
        })
    
    def analyze_packets(self, packets):
        results = {
            'total_packets': len(packets),
            'total_size': sum(p['packet_size'] for p in packets),
            'protocols': {},
            'top_sources': {},
            'top_destinations': {},
            'anomalies': []
        }
        
        source_counts = defaultdict(int)
        destination_counts = defaultdict(int)
        
        for packet in packets:
            # 更新协议统计
            protocol = packet['protocol']
            self.protocol_stats[protocol]['count'] += 1
            self.protocol_stats[protocol]['total_size'] += packet['packet_size']
            
            # 更新源IP统计
            source_ip = packet['source_ip']
            source_counts[source_ip] += 1
            
            # 更新目标IP统计
            destination_ip = packet['destination_ip']
            destination_counts[destination_ip] += 1
            
            # 检测异常
            anomaly = self.detect_anomaly(packet)
            if anomaly:
                results['anomalies'].append(anomaly)
        
        # 计算协议分布
        for protocol, stats in self.protocol_stats.items():
            results['protocols'][protocol] = {
                'count': stats['count'],
                'percentage': stats['count'] / results['total_packets'] * 100 if results['total_packets'] > 0 else 0
            }
        
        # 计算Top源IP
        sorted_sources = sorted(source_counts.items(), key=lambda x: x[1], reverse=True)[:5]
        for ip, count in sorted_sources:
            results['top_sources'][ip] = count
        
        # 计算Top目标IP
        sorted_destinations = sorted(destination_counts.items(), key=lambda x: x[1], reverse=True)[:5]
        for ip, count in sorted_destinations:
            results['top_destinations'][ip] = count
        
        return results
    
    def detect_anomaly(self, packet):
        # 简单的异常检测逻辑
        # 1. 检查数据包大小
        if packet['packet_size'] > 1500:
            return {
                'type': '大型数据包',
                'description': f'数据包大小 {packet["packet_size"]} 超过正常限制',
                'severity': '高',
                'packet': packet
            }
        
        # 2. 检查端口
        suspicious_ports = [22, 23, 25, 1433, 3306, 3389]
        if packet['destination_port'] in suspicious_ports:
            return {
                'type': '可疑端口',
                'description': f'连接到可疑端口 {packet["destination_port"]}',
                'severity': '中',
                'packet': packet
            }
        
        return None
