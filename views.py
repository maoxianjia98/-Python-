from flask import render_template, request, jsonify
from flask_login import login_required, current_user
from app import app
from app.models.models import TrafficData, VulnerabilityScan
from app.network.capture import TrafficCapture
from app.network.analysis import TrafficAnalyzer
from app.vulnerability.scan import VulnerabilityScanner
from datetime import datetime
import json

# 全局实例
capture = TrafficCapture()
analyzer = TrafficAnalyzer()
scanner = VulnerabilityScanner()

@login_required
def dashboard():
    # 模拟数据
    current_time = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    total_packets = 1250
    total_anomalies = 15
    open_ports = 12
    total_vulnerabilities = 8
    
    return render_template('dashboard.html', 
                          current_time=current_time,
                          total_packets=total_packets,
                          total_anomalies=total_anomalies,
                          open_ports=open_ports,
                          total_vulnerabilities=total_vulnerabilities)

@login_required
def traffic_analysis():
    if request.method == 'POST':
        action = request.form.get('action')
        if action == 'start_capture':
            capture.start_capture()
            return jsonify({'status': 'success', 'message': '捕获已开始'})
        elif action == 'stop_capture':
            capture.stop_capture()
            return jsonify({'status': 'success', 'message': '捕获已停止'})
        elif action == 'analyze':
            packets = capture.get_captured_packets()
            results = analyzer.analyze_packets(packets)
            return jsonify({'status': 'success', 'results': results})
    return render_template('traffic_analysis.html')

@login_required
def vulnerability_scan():
    if request.method == 'POST':
        target_ip = request.form.get('target_ip')
        start_port = int(request.form.get('start_port', 1))
        end_port = int(request.form.get('end_port', 1024))
        
        # 执行漏洞扫描
        scan_results = scanner.scan(target_ip)
        return jsonify({'status': 'success', 'results': scan_results})
    return render_template('vulnerability_scan.html')
