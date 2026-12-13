import os
import secrets

BASE_DIR = os.path.abspath(os.path.dirname(__file__))

database_url = os.environ.get('DATABASE_URL')

if database_url and database_url.startswith("postgres://"):
    database_url = database_url.replace(
        "postgres://",
        "postgresql+psycopg2://",
        1
    )

elif database_url and database_url.startswith("postgresql://"):
    database_url = database_url.replace(
        "postgresql://",
        "postgresql+psycopg2://",
        1
    )


class Config:
    SECRET_KEY = os.environ.get('SECRET_KEY') or secrets.token_hex(32)

    SQLALCHEMY_DATABASE_URI = database_url or f'sqlite:///{os.path.join(BASE_DIR, "cybershield.db")}'
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = 'Lax'
    SESSION_COOKIE_SECURE = False
    PERMANENT_SESSION_LIFETIME = 86400

    RESET_TOKEN_EXPIRY = 900

    TIMEZONE_OFFSET_HOURS = 5
    TIMEZONE_OFFSET_MINUTES = 30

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