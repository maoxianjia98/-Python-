class Config:
    SECRET_KEY = 'network-security-system-secret-key'
    # 使用SQLite数据库替代MySQL
    SQLALCHEMY_DATABASE_URI = 'sqlite:///network_security.db'
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    UPLOAD_FOLDER = 'static/uploads'
