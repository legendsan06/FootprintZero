from sqlalchemy import Column, Integer, String, Text, DateTime, JSON
from database import Base
import datetime

class ScanRecord(Base):
    __tablename__ = "scan_records"

    id = Column(Integer, primary_key=True, index=True)
    user_email = Column(String, index=True)
    scanned_at = Column(DateTime, default=datetime.datetime.utcnow)
    breaches_found = Column(JSON) # Store breach data directly for MVP

class ErasureRequest(Base):
    __tablename__ = "erasure_requests"

    id = Column(Integer, primary_key=True, index=True)
    company_name = Column(String)
    user_email = Column(String)
    jurisdiction = Column(String)
    draft_body = Column(Text)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)

class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    email = Column(String, unique=True, index=True)
    password_hash = Column(String)

class UserSession(Base):
    __tablename__ = "user_sessions"

    id = Column(Integer, primary_key=True, index=True)
    user_email = Column(String, index=True)
    token = Column(String, unique=True, index=True)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)
