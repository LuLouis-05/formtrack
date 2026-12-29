from fastapi import FastAPI, HTTPException, Depends, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from pydantic import BaseModel
from datetime import datetime, timedelta
from typing import List, Optional
import sqlite3
import hashlib
from jose import JWTError, jwt

# ตั้งค่าพื้นฐานสำหรับ JWT
SECRET_KEY = "formtrack-super-secret-key-change-in-production"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60 * 24  # 1 วัน

app = FastAPI(title="FORMTRACK API")

# อนุญาตให้ Frontend เชื่อมต่อข้ามโดเมน (CORS)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="api/login")
DB_NAME = "formtrack.db"

# สร้างตารางฐานข้อมูล SQLite
def init_db():
    conn = sqlite3.connect(DB_NAME)
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS workouts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            exercise TEXT NOT NULL,
            reps INTEGER NOT NULL,
            duration_sec INTEGER NOT NULL,
            form_score INTEGER DEFAULT 95,
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users (id)
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS feedback (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            rating INTEGER NOT NULL,
            comment TEXT,
            created_at TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()

init_db()

# ฟังก์ชันช่วยเข้ารหัสรหัสผ่านและสร้าง Token
def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode()).hexdigest()

def create_access_token(data: dict):
    to_encode = data.copy()
    expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

def get_current_user(token: str = Depends(oauth2_scheme)):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        user_id: int = payload.get("user_id")
        username: str = payload.get("sub")
        if user_id is None:
            raise HTTPException(status_code=401, detail="Invalid token")
        return {"id": user_id, "username": username}
    except JWTError:
        raise HTTPException(status_code=401, detail="Could not validate credentials")

# Models สำหรับรับข้อมูลจาก Frontend
class UserRegister(BaseModel):
    username: str
    email: str
    password: str

class WorkoutCreate(BaseModel):
    exercise: str      # เช่น Squat, Plank, Lunge
    reps: int          # จำนวนครั้ง (หรือวินาทีสำหรับ Plank)
    duration_sec: int  # ระยะเวลารวม (วินาที)
    form_score: Optional[int] = 95

class FeedbackCreate(BaseModel):
    rating: int
    comment: Optional[str] = ""

# --- API Endpoints ---

@app.post("/api/register")
def register(user: UserRegister):
    conn = sqlite3.connect(DB_NAME)
    c = conn.cursor()
    try:
        c.execute(
            "INSERT INTO users (username, email, password_hash, created_at) VALUES (?, ?, ?, ?)",
            (user.username, user.email, hash_password(user.password), datetime.now().isoformat())
        )
        conn.commit()
        return {"message": "สมัครสมาชิกสำเร็จ"}
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=400, detail="ชื่อผู้ใช้หรืออีเมลนี้ถูกใช้งานแล้ว")
    finally:
        conn.close()

@app.post("/api/login")
def login(form_data: OAuth2PasswordRequestForm = Depends()):
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    c.execute("SELECT * FROM users WHERE username = ?", (form_data.username,))
    user = c.fetchone()
    conn.close()

    if not user or user["password_hash"] != hash_password(form_data.password):
        raise HTTPException(status_code=401, detail="ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง")

    token = create_access_token({"sub": user["username"], "user_id": user["id"]})
    return {
        "access_token": token,
        "token_type": "bearer",
        "username": user["username"]
    }

@app.post("/api/workouts")
def save_workout(workout: WorkoutCreate, current_user: dict = Depends(get_current_user)):
    conn = sqlite3.connect(DB_NAME)
    c = conn.cursor()
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M")
    c.execute(
        "INSERT INTO workouts (user_id, exercise, reps, duration_sec, form_score, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        (current_user["id"], workout.exercise, workout.reps, workout.duration_sec, workout.form_score, now_str)
    )
    conn.commit()
    conn.close()
    return {"message": "บันทึกผลการฝึกเรียบร้อย"}

@app.get("/api/workouts/stats")
def get_stats(current_user: dict = Depends(get_current_user)):
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    
    c.execute(
        "SELECT id, exercise, reps, duration_sec, form_score, created_at FROM workouts WHERE user_id = ? ORDER BY id DESC",
        (current_user["id"],)
    )
    rows = [dict(row) for row in c.fetchall()]
    conn.close()

    total_sessions = len(rows)
    total_reps = sum(r["reps"] for r in rows)
    total_duration = sum(r["duration_sec"] for r in rows)
    avg_score = round(sum(r["form_score"] for r in rows) / total_sessions, 1) if total_sessions > 0 else 0

    return {
        "username": current_user["username"],
        "summary": {
            "total_sessions": total_sessions,
            "total_reps": total_reps,
            "total_duration_sec": total_duration,
            "avg_form_score": avg_score
        },
        "history": rows
    }

@app.get("/health")
def health_check():
    return {"status": "ok"}

@app.post("/api/feedback")
def submit_feedback(fb: FeedbackCreate):
    conn = sqlite3.connect(DB_NAME)
    c = conn.cursor()
    c.execute(
        "INSERT INTO feedback (user_id, rating, comment, created_at) VALUES (?, ?, ?, ?)",
        (None, fb.rating, fb.comment, datetime.now().isoformat())
    )
    conn.commit()
    conn.close()
    return {"message": "ขอบคุณสำหรับข้อเสนอแนะ"}

    