from fastapi import FastAPI, HTTPException, Depends
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session
from pydantic import BaseModel
from typing import List, Optional
import uvicorn
import os
import json
import requests
import google.generativeai as genai
from dotenv import load_dotenv
from datetime import datetime

import hashlib
import secrets
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from database import engine, SessionLocal, Base
import models

# Create database tables
models.Base.metadata.create_all(bind=engine)

# Load environment variables
load_dotenv()

# Configure Gemini
api_key = os.getenv("GEMINI_API_KEY")
if api_key and api_key != "your_api_key_here":
    genai.configure(api_key=api_key)
    # Using gemini-1.5-pro or gemini-pro
    gemini_model = genai.GenerativeModel('gemini-1.5-pro')
else:
    gemini_model = None


app = FastAPI(
    title="Digital Footprint Tracker API",
    description="Backend API for tracking digital footprints and automating data deletion requests.",
    version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Dependency to get database session
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

security = HTTPBearer()

def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode()).hexdigest()

def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security), db: Session = Depends(get_db)):
    token = credentials.credentials
    session = db.query(models.UserSession).filter(models.UserSession.token == token).first()
    if not session:
        raise HTTPException(status_code=401, detail="Invalid or expired token")
    return session.user_email

# --- Pydantic Models ---
class UserDataQuery(BaseModel):
    email: Optional[str] = None
    phone: Optional[str] = None
    name: Optional[str] = None

class BreachRecord(BaseModel):
    source: str
    data_classes_exposed: List[str]
    description: str
    risk_level: str

class DeletionRequestParams(BaseModel):
    company_name: str
    user_name: str
    user_email: str
    jurisdiction: str = "GDPR"

class DeletionDraftResponse(BaseModel):
    subject: str
    body: str
    suggested_dpo_email: str

class ScanHistoryResponse(BaseModel):
    id: int
    user_email: str
    scanned_at: datetime
    breaches_found: list

    class Config:
        from_attributes = True

class ErasureRequestHistoryResponse(BaseModel):
    id: int
    company_name: str
    user_email: str
    jurisdiction: str
    draft_body: str
    created_at: datetime

    class Config:
        from_attributes = True

class AuthRegister(BaseModel):
    email: str
    password: str

class AuthLogin(BaseModel):
    email: str
    password: str

# --- Endpoints ---

@app.get("/")
def read_root():
    return {"message": "Digital Footprint API is running."}

@app.post("/api/v1/auth/register")
def register(user: AuthRegister, db: Session = Depends(get_db)):
    existing = db.query(models.User).filter(models.User.email == user.email).first()
    if existing:
        raise HTTPException(status_code=400, detail="Email already registered")
    
    new_user = models.User(email=user.email, password_hash=hash_password(user.password))
    db.add(new_user)
    db.commit()
    return {"message": "User registered successfully"}

@app.post("/api/v1/auth/login")
def login(user: AuthLogin, db: Session = Depends(get_db)):
    db_user = db.query(models.User).filter(models.User.email == user.email).first()
    if not db_user or db_user.password_hash != hash_password(user.password):
        raise HTTPException(status_code=401, detail="Invalid email or password")
    
    token = secrets.token_hex(32)
    session = models.UserSession(user_email=user.email, token=token)
    db.add(session)
    db.commit()
    return {"token": token, "email": user.email}

@app.post("/api/v1/scan", response_model=List[BreachRecord])
def scan_footprint(query: UserDataQuery, current_user: str = Depends(get_current_user), db: Session = Depends(get_db)):
    """
    Scans for exposed data across the web and logs the scan in the database.
    """
    if not query.email and not query.phone:
        raise HTTPException(status_code=400, detail="Must provide email or phone to scan.")
    
    results = []
    hibp_api_key = os.getenv("HIBP_API_KEY")

    if hibp_api_key and query.email:
        headers = {
            "hibp-api-key": hibp_api_key,
            "user-agent": "digital-footprint-tracker"
        }
        url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{query.email}"
        try:
            response = requests.get(url, headers=headers)
            if response.status_code == 200:
                breaches = response.json()
                for b in breaches:
                    results.append(BreachRecord(
                        source=b.get("Name", "Unknown Source"),
                        data_classes_exposed=b.get("DataClasses", []),
                        description=b.get("Description", "No description available."),
                        risk_level="High"
                    ))
            elif response.status_code == 404:
                # 404 means no breaches found for this email, which is good!
                pass
            else:
                print(f"HIBP API error: {response.status_code} - {response.text}")
        except Exception as e:
            print(f"Failed to fetch from HIBP: {e}")

    # Fallback to Mock Results if no results were fetched (e.g. no API key or API failed)
    if not results and not hibp_api_key:
        results = [
            BreachRecord(
                source="MockSocialMediaApp",
                data_classes_exposed=["Email", "Name", "Phone Number", "Location"],
                description="A breach in 2024 exposed user profiles including personal contact info. (Mock Data - Configure HIBP_API_KEY for real results)",
                risk_level="High"
            ),
            BreachRecord(
                source="DataBrokerInc",
                data_classes_exposed=["Name", "Purchase History", "Email"],
                description="Data scraped from public records and sold legally. (Mock Data - Configure HIBP_API_KEY for real results)",
                risk_level="Medium"
            )
        ]

    # Save to database
    breaches_json = [breach.model_dump() for breach in results]
    scan_record = models.ScanRecord(
        user_email=current_user,
        breaches_found=breaches_json
    )
    db.add(scan_record)
    db.commit()
    db.refresh(scan_record)

    return results

@app.post("/api/v1/eraser/draft", response_model=DeletionDraftResponse)
def draft_deletion_request(params: DeletionRequestParams, current_user: str = Depends(get_current_user), db: Session = Depends(get_db)):
    """
    Uses Gemini to draft a legally binding data deletion request and saves it to DB.
    """
    legal_framework = params.jurisdiction
    suggested_email = f"privacy@{params.company_name.lower().replace(' ', '')}.com"
    subject = f"{legal_framework} Right to Erasure Request - {params.user_name}"

    if gemini_model:
        prompt = f"""
        Write a professional, legally-sound {legal_framework} Right to Erasure (Data Deletion) request email.
        The email is addressed to the Data Protection Officer at {params.company_name}.
        The requester's name is {params.user_name}.
        The requester's email associated with the account is {params.user_email}.
        Do not include placeholders like [Your Address] if the info is not provided, just keep it general.
        Only return the body of the email, no intro or outro.
        """
        try:
            response = gemini_model.generate_content(prompt)
            draft_body = response.text.strip()
        except Exception as e:
            # Fallback if Gemini fails
            print(f"Gemini generation failed: {e}")
            draft_body = _get_fallback_draft(params)
    else:
        print("Gemini model not configured. Using fallback draft.")
        draft_body = _get_fallback_draft(params)

    # Save to database
    erasure_request = models.ErasureRequest(
        company_name=params.company_name,
        user_email=current_user,
        jurisdiction=params.jurisdiction,
        draft_body=draft_body
    )
    db.add(erasure_request)
    db.commit()
    db.refresh(erasure_request)

    return DeletionDraftResponse(
        subject=subject,
        body=draft_body,
        suggested_dpo_email=suggested_email
    )

def _get_fallback_draft(params: DeletionRequestParams) -> str:
    return f"""
To the Data Protection Officer at {params.company_name},

I am writing to you to formally request the deletion of all personal data that your company holds about me, in accordance with the {params.jurisdiction}.

My details are as follows:
Name: {params.user_name}
Email associated with account: {params.user_email}

Please confirm once this data has been permanently erased from your systems, as well as any third-party processors you have shared it with.

Sincerely,
{params.user_name}
    """.strip()

@app.get("/api/v1/scans", response_model=List[ScanHistoryResponse])
def get_scan_history(current_user: str = Depends(get_current_user), db: Session = Depends(get_db)):
    """Retrieve scan history for a user."""
    scans = db.query(models.ScanRecord).filter(models.ScanRecord.user_email == current_user).order_by(models.ScanRecord.scanned_at.desc()).all()
    return scans

@app.get("/api/v1/erasure-requests", response_model=List[ErasureRequestHistoryResponse])
def get_erasure_requests(current_user: str = Depends(get_current_user), db: Session = Depends(get_db)):
    """Retrieve right-to-erasure drafts history for a user."""
    requests = db.query(models.ErasureRequest).filter(models.ErasureRequest.user_email == current_user).order_by(models.ErasureRequest.created_at.desc()).all()
    return requests

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000)
