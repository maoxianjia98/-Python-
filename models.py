from datetime import datetime
from app.models.db import db

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password = db.Column(db.String(128), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    
    # Flask-Login 要求的属性和方法
    @property
    def is_authenticated(self):
        return True
    
    @property
    def is_active(self):
        return True
    
    @property
    def is_anonymous(self):
        return False
    
    def get_id(self):
        return str(self.id)

class TrafficData(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    source_ip = db.Column(db.String(20), nullable=False)
    destination_ip = db.Column(db.String(20), nullable=False)
    source_port = db.Column(db.Integer, nullable=False)
    destination_port = db.Column(db.Integer, nullable=False)
    protocol = db.Column(db.String(10), nullable=False)
    packet_size = db.Column(db.Integer, nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    is_anomalous = db.Column(db.Boolean, default=False)
    anomaly_score = db.Column(db.Float, default=0.0)

class VulnerabilityScan(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    target_ip = db.Column(db.String(20), nullable=False)
    scan_time = db.Column(db.DateTime, default=datetime.utcnow)
    open_ports = db.Column(db.Text, nullable=True)
    services = db.Column(db.Text, nullable=True)
    vulnerabilities = db.Column(db.Text, nullable=True)
