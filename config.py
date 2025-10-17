import os
from dotenv import load_dotenv

load_dotenv()

class Config:
    # إعدادات قاعدة البيانات
    SQLALCHEMY_DATABASE_URI = "mysql+pymysql://root:@localhost:3306/cybersecurity_dashboard"
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    
    # إعدادات Flask
    SECRET_KEY = os.getenv('SECRET_KEY', 'your-super-secret-key-change-this-in-production')
    FLASK_ENV = os.getenv('FLASK_ENV', 'development')
    FLASK_DEBUG = os.getenv('FLASK_DEBUG', 'True').lower() == 'true'
    
    # إعدادات الأمان
    SESSION_COOKIE_SECURE = os.getenv('SESSION_COOKIE_SECURE', 'False').lower() == 'true'
    SESSION_COOKIE_HTTPONLY = os.getenv('SESSION_COOKIE_HTTPONLY', 'True').lower() == 'true'
    PERMANENT_SESSION_LIFETIME = int(os.getenv('PERMANENT_SESSION_LIFETIME', 3600))
    
    # إعدادات Socket.IO
    SOCKETIO_ASYNC_MODE = os.getenv('SOCKETIO_ASYNC_MODE', 'eventlet')
