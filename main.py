import os
import sqlite3  #nie je produkcna databaza
from datetime import datetime, timedelta, timezone

from ecdsa.der import encode_length
from fastapi import FastAPI, Depends, HTTPException, status, Request, Form
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm, oauth2
from fastapi.templating import Jinja2Templates
from jose import jwt, JWTError
from jose.constants import ALGORITHMS
from passlib.context import CryptContext
from pydantic import BaseModel, Field, deprecated

SECRET_KEY = os.environ.get("APP_SECRET", "MOJEHESLO")
ALGORITHM = "HS256"
TOKEN_MINUTES = 30
DB_FILE = "users.db"

pwd_ctx = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2 = OAuth2PasswordBearer(tokenUrl="login")
app = FastAPI(title="Login demo")

# Nastavenie zložky pre HTML súbory
templates = Jinja2Templates(directory="templates")


def get_db():
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()


@app.on_event("startup")
def init_db():
    with sqlite3.connect(DB_FILE) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)


class UserCreate(BaseModel):
    username: str = Field(min_length=3, max_length=50)
    email: str
    password: str = Field(min_length=8)


class UserOut(BaseModel):
    id: int
    username: str
    email: str


class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"


def create_token(username: str) -> str:
    exp = datetime.now(timezone.utc) + timedelta(minutes=TOKEN_MINUTES)
    return jwt.encode({"sub": username, "exp": exp}, SECRET_KEY, algorithm=ALGORITHM)


def verify_token_and_get_user(token: str, db: sqlite3.Connection):
    """Spoločná funkcia na overenie JWT tokenu pre API aj web."""
    try:
        username = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM]).get("sub")
        if not username:
            return None
    except JWTError:
        return None
    row = db.execute(
        "SELECT id, username, email FROM users WHERE username = ?", (username,)
    ).fetchone()
    return dict(row) if row else None


# --- PÔVODNÉ API ENDPOINTY ---

def current_user(token: str = Depends(oauth2), db: sqlite3.Connection = Depends(get_db)):
    user = verify_token_and_get_user(token, db)
    if user is None:
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "Neplatný token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user


# ======================================
# REGISTRACNA STRANKA
# ======================================

@app.get("/register", response_class=HTMLResponse)
def register_page(request: Request):

    return templates.TemplateResponse(
        request=request,
        name="register.html"
    )


# ======================================
# SPRACOVANIE REGISTRACIE
# ======================================

@app.post("/web-register", response_class=HTMLResponse)
def web_register(
    request: Request,
    username: str = Form(...),
    email: str = Form(...),
    password: str = Form(...),
    confirm_password: str = Form(...),
    db: sqlite3.Connection = Depends(get_db)
):

    def registration_error(message):
        return templates.TemplateResponse(
            request=request,
            name="register.html",
            context={"error": message},
            status_code=400
        )

    # Kontrola používateľského mena
    if not 3 <= len(username) <= 50:
        return registration_error(
            "Používateľské meno musí mať 3 až 50 znakov."
        )

    # Kontrola hesla
    if len(password) < 8:
        return registration_error(
            "Heslo musí obsahovať aspoň 8 znakov."
        )

    # Kontrola zhody hesiel
    if password != confirm_password:
        return registration_error(
            "Heslá sa nezhodujú."
        )

    # Kontrola existujúceho používateľa
    existing_user = db.execute(
        """
        SELECT id FROM users
        WHERE username = ? OR email = ?
        """,
        (username, email)
    ).fetchone()

    if existing_user:
        return registration_error(
            "Používateľ alebo e-mail už existuje."
        )

    # Hashovanie hesla
    password_hash = pwd_ctx.hash(password)

    # Uloženie používateľa
    try:
        db.execute(
            """
            INSERT INTO users
            (username, email, password_hash, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (
                username,
                email,
                password_hash,
                datetime.now(timezone.utc).isoformat()
            )
        )

        db.commit()

    except sqlite3.IntegrityError:
        db.rollback()
        return registration_error(
            "Používateľ alebo e-mail už existuje."
        )

    # Presmerovanie na prihlasovaciu stránku
    return RedirectResponse(
        url="/",
        status_code=303
    )


@app.post("/login", response_model=Token)
def login(form: OAuth2PasswordRequestForm = Depends(),
          db: sqlite3.Connection = Depends(get_db)):
    row = db.execute("SELECT * FROM users WHERE username = ?",
                     (form.username,)).fetchone()
    if row is None or not pwd_ctx.verify(form.password, row["password_hash"]):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Nesprávne meno alebo heslo")
    return Token(access_token=create_token(row["username"]))


@app.get("/me", response_model=UserOut)
def me(user: dict = Depends(current_user)):
    return user


# --- NOVÉ WEBOVÉ STRÁNKY (HTML) ---

@app.get("/", response_class=HTMLResponse)
def login_page(request: Request):
    return templates.TemplateResponse(request=request, name="login.html")


@app.post("/web-login", response_class=HTMLResponse)
def web_login(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    db: sqlite3.Connection = Depends(get_db),
):
    row = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    if row is None or not pwd_ctx.verify(password, row["password_hash"]):
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            context={"error": "Nesprávne meno alebo heslo"},
            status_code=401,
        )

    token = create_token(row["username"])
    response = RedirectResponse(url="/menu", status_code=status.HTTP_303_SEE_OTHER)
    response.set_cookie(
        key="access_token",
        value=token,
        httponly=True,
        max_age=TOKEN_MINUTES * 60,
    )
    return response


@app.get("/menu", response_class=HTMLResponse)
def menu_page(request: Request, db: sqlite3.Connection = Depends(get_db)):
    token = request.cookies.get("access_token")
    user = verify_token_and_get_user(token, db) if token else None

    # Ak používateľ nie je prihlásený, presmeruj ho späť na login
    if user is None:
        return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)

    return templates.TemplateResponse(
        request=request,
        name="menu.html",
        context={"user": user},
    )


@app.get("/logout")
def logout():
    response = RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)
    response.delete_cookie("access_token")
    return response
