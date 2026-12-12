import os
import json
import secrets
from datetime import datetime, timezone, timedelta
from werkzeug.security import generate_password_hash, check_password_hash
from sqlalchemy import create_engine, Column, Integer, String, Text, Float, DateTime, ForeignKey
from sqlalchemy.orm import declarative_base, relationship, scoped_session, sessionmaker

Base = declarative_base()

# Define scoped session factory
db_session = scoped_session(sessionmaker(autocommit=False, autoflush=False))
Base.query = db_session.query_property()

engine = None

def init_db(database_uri):
    """Initializes the database engine, configures scoped session, and creates tables."""
    global engine
    # Make sure directory for SQLite database exists
    if database_uri.startswith('sqlite:///'):
        db_path = database_uri.replace('sqlite:///', '')
        db_dir = os.path.dirname(db_path)
        if db_dir:
            os.makedirs(db_dir, exist_ok=True)

    engine = create_engine(database_uri, echo=False, pool_pre_ping=True)
    db_session.configure(bind=engine)
    Base.metadata.create_all(bind=engine)
    return db_session

class User(Base):
    __tablename__ = 'users'

    id = Column(Integer, primary_key=True)
    username = Column(String(80), unique=True, nullable=False, index=True)
    email = Column(String(120), unique=True, nullable=False, index=True)
    password_hash = Column(String(256), nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    
    reset_token = Column(String(128), nullable=True)
    reset_token_expiration = Column(DateTime, nullable=True)

    # Relationships
    scans = relationship('ScanHistory', back_populates='user', cascade='all, delete-orphan', order_by='desc(ScanHistory.created_at)')
    quiz_results = relationship('QuizResult', back_populates='user', cascade='all, delete-orphan', order_by='desc(QuizResult.created_at)')

    # Password management
    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

    # Password reset tokens
    def generate_reset_token(self, expiry_minutes=15):
        self.reset_token = secrets.token_urlsafe(32)
        self.reset_token_expiration = datetime.now(timezone.utc) + timedelta(minutes=expiry_minutes)
        return self.reset_token

    def verify_reset_token(self, token):
        if not self.reset_token or not self.reset_token_expiration:
            return False
        if self.reset_token != token:
            return False
        now = datetime.now(timezone.utc)
        if self.reset_token_expiration.tzinfo is None:
            token_exp = self.reset_token_expiration.replace(tzinfo=timezone.utc)
        else:
            token_exp = self.reset_token_expiration
        return now <= token_exp

    def clear_reset_token(self):
        self.reset_token = None
        self.reset_token_expiration = None

    # Flask-Login integration methods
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

    def __repr__(self):
        return f'<User {self.username}>'


class ScanHistory(Base):
    __tablename__ = 'scan_history'

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey('users.id', ondelete='CASCADE'), nullable=False, index=True)
    scan_type = Column(String(30), nullable=False)  # 'url', 'message', 'app'
    input_preview = Column(Text, nullable=False)
    risk_score = Column(Integer, nullable=False)
    risk_category = Column(String(20), nullable=False)  # 'LOW', 'MEDIUM', 'HIGH'
    details_json = Column(Text, nullable=True)  # JSON-encoded metadata
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), index=True)

    user = relationship('User', back_populates='scans')

    @property
    def ist_created_at(self):
        """Returns the created_at timestamp converted to Indian Standard Time (IST, UTC+5:30)."""
        if not self.created_at:
            return ""
        dt = self.created_at
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        ist_zone = timezone(timedelta(hours=5, minutes=30))
        ist_dt = dt.astimezone(ist_zone)
        return ist_dt.strftime('%d %b %Y, %I:%M %p IST')

    @property
    def details(self):
        if self.details_json:
            try:
                return json.loads(self.details_json)
            except Exception:
                return {}
        return {}

    def __repr__(self):
        return f'<ScanHistory {self.scan_type} Score={self.risk_score}>'


class QuizResult(Base):
    __tablename__ = 'quiz_results'

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey('users.id', ondelete='CASCADE'), nullable=False, index=True)
    score = Column(Integer, nullable=False)
    total_questions = Column(Integer, nullable=False)
    percentage = Column(Float, nullable=False)
    category = Column(String(50), nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), index=True)

    user = relationship('User', back_populates='quiz_results')

    @property
    def ist_created_at(self):
        if not self.created_at:
            return ""
        dt = self.created_at
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        ist_zone = timezone(timedelta(hours=5, minutes=30))
        ist_dt = dt.astimezone(ist_zone)
        return ist_dt.strftime('%d %b %Y, %I:%M %p IST')

    def __repr__(self):
        return f'<QuizResult {self.score}/{self.total_questions}>'
