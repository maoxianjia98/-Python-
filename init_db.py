from app import app
from app.models.db import db
from app.models.models import User, TrafficData, VulnerabilityScan

with app.app_context():
    db.create_all()
    print('Database tables created successfully!')
