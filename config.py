import os
import secrets

BASE_DIR = os.path.abspath(os.path.dirname(__file__))

class Config:
    """Base application configuration."""
    SECRET_KEY = os.environ.get('SECRET_KEY') or secrets.token_hex(32)
    
    # SQLite Database URI
    DB_NAME = 'cybershield.db'
    SQLALCHEMY_DATABASE_URI = os.environ.get('DATABASE_URL') or f'sqlite:///{os.path.join(BASE_DIR, DB_NAME)}'
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    
    # Session & Security Settings
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = 'Lax'
    SESSION_COOKIE_SECURE = False  # Set to True in production with HTTPS
    PERMANENT_SESSION_LIFETIME = 86400  # 1 day in seconds
    
    # Password Reset Token Expiry (in seconds, 15 minutes)
    RESET_TOKEN_EXPIRY = 900
    
    # Timezone definition for display (IST is UTC + 5:30)
    TIMEZONE_OFFSET_HOURS = 5
    TIMEZONE_OFFSET_MINUTES = 30
    
    # ML Models directory
    ML_DIR = os.path.join(BASE_DIR, 'ml')
    SAVED_MODELS_DIR = os.path.join(ML_DIR, 'saved_models')
    DATASET_DIR = os.path.join(ML_DIR, 'dataset')

class DevelopmentConfig(Config):
    DEBUG = True

class ProductionConfig(Config):
    DEBUG = False
    SESSION_COOKIE_SECURE = True

config_by_name = {
    'development': DevelopmentConfig,
    'production': ProductionConfig,
    'default': DevelopmentConfig
}
