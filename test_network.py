import unittest
from app.network.capture import TrafficCapture
from app.network.analysis import TrafficAnalyzer

class TestNetworkModule(unittest.TestCase):
    def test_traffic_capture(self):
        # 测试流量捕获功能
        capture = TrafficCapture()
        self.assertFalse(capture.is_capturing)
        
        # 启动捕获
        capture.start_capture()
        self.assertTrue(capture.is_capturing)
        
        # 停止捕获
        capture.stop_capture()
        self.assertFalse(capture.is_capturing)
    
    def test_traffic_analysis(self):
        # 测试流量分析功能
        analyzer = TrafficAnalyzer()
        
        # 模拟数据包
        test_packets = [
            {
                'source_ip': '192.168.1.100',
                'destination_ip': '192.168.1.1',
                'source_port': 12345,
                'destination_port': 80,
                'protocol': 'TCP',
                'packet_size': 100,
                'timestamp': 1620000000
            },
            {
                'source_ip': '192.168.1.101',
                'destination_ip': '192.168.1.1',
                'source_port': 54321,
                'destination_port': 443,
                'protocol': 'TCP',
                'packet_size': 200,
                'timestamp': 1620000001
            }
        ]
        
        # 分析数据包
        results = analyzer.analyze_packets(test_packets)
        
        # 验证分析结果
        self.assertEqual(results['total_packets'], 2)
        self.assertEqual(results['total_size'], 300)
        self.assertIn('TCP', results['protocols'])

if __name__ == '__main__':
    unittest.main()
