import hashlib
import sqlite3
import subprocess
from pathlib import Path
from typing import Optional

import yaml
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from jose import jwt
from pydantic import BaseModel

app = FastAPI(title="TaskLab - Vulnerable CRUD Lab")

BASE_DIR = Path(__file__).resolve().parent.parent
FRONTEND_DIR = BASE_DIR / "frontend"
DB_PATH = BASE_DIR / "backend" / "lab.db"

# VULNERABILIDADE 1: Hardcoded Secret (pego por Semgrep e Trivy Secret Scan)
JWT_SECRET = "sk_live_hardcoded_super_secret_key_99887766"
JWT_ALGORITHM = "HS256"


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS notes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            owner_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            content TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'aberta'
        )
        """
    )

    # Seed inicial (apenas se vazio)
    if cur.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        # VULNERABILIDADE 2: Hash fraco com MD5 sem salt (pego pelo Semgrep)
        alice_pw = hashlib.md5(b"alice123").hexdigest()
        bob_pw = hashlib.md5(b"bob123").hexdigest()
        cur.execute(
            "INSERT INTO users (username, password_hash) VALUES (?, ?)",
            ("alice", alice_pw),
        )
        cur.execute(
            "INSERT INTO users (username, password_hash) VALUES (?, ?)",
            ("bob", bob_pw),
        )
        cur.execute(
            "INSERT INTO notes (owner_id, title, content, status) VALUES (?, ?, ?, ?)",
            (1, "Checklist semanal", "Revisar alertas do pipeline CI/CD.", "aberta"),
        )
        cur.execute(
            "INSERT INTO notes (owner_id, title, content, status) VALUES (?, ?, ?, ?)",
            (2, "Credenciais internas (Privado - Bob)", "Chave de backup: LAB-SECRET-2026", "privada"),
        )
    conn.commit()
    conn.close()


init_db()


class LoginRequest(BaseModel):
    username: str
    password: str


class NoteInput(BaseModel):
    title: str
    content: str
    status: str = "aberta"


class YamlImportRequest(BaseModel):
    raw_yaml: str


def get_current_user_id(authorization: Optional[str]) -> int:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Token ausente")
    token = authorization.split(" ", 1)[1]
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        return int(payload["sub"])
    except Exception:
        raise HTTPException(status_code=401, detail="Token inválido")


# ---------- AUTH ----------

@app.post("/api/login")
def login(data: LoginRequest):
    pw_hash = hashlib.md5(data.password.encode()).hexdigest()
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    # SQL Injection no mesmo escopo do sqlite3.connect -> detectado pelo Semgrep OSS
    cur.execute(
        f"SELECT id, username FROM users WHERE username = '{data.username}' AND password_hash = '{pw_hash}'"
    )
    user = cur.fetchone()
    conn.close()

    if not user:
        raise HTTPException(status_code=401, detail="Credenciais inválidas")

    token = jwt.encode(
        {"sub": str(user["id"]), "username": user["username"]},
        JWT_SECRET,
        algorithm=JWT_ALGORITHM,
    )
    return {"access_token": token, "user_id": user["id"], "username": user["username"]}


# ---------- CRUD DE NOTAS ----------

@app.get("/api/notes")
def list_notes(
    q: Optional[str] = None,
    authorization: Optional[str] = Header(default=None),
):
    user_id = get_current_user_id(authorization)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    if q:
        # SQL Injection detectado pelo Semgrep OSS
        cur.execute(
            f"SELECT id, owner_id, title, content, status FROM notes WHERE owner_id = {user_id} AND title LIKE '%{q}%'"
        )
        rows = cur.fetchall()
    else:
        rows = cur.execute(
            "SELECT id, owner_id, title, content, status FROM notes WHERE owner_id = ?",
            (user_id,),
        ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


@app.get("/api/notes/{note_id}")
def get_note(note_id: int, authorization: Optional[str] = Header(default=None)):
    # Autentica o usuário, mas NÃO valida se a nota pertence a ele
    _ = get_current_user_id(authorization)
    conn = get_db()
    # VULNERABILIDADE 5: IDOR / BOLA (falha de lógica — SAST geralmente não detecta)
    row = conn.execute(
        "SELECT id, owner_id, title, content, status FROM notes WHERE id = ?",
        (note_id,),
    ).fetchone()
    conn.close()
    if not row:
        raise HTTPException(status_code=404, detail="Nota não encontrada")
    return dict(row)


@app.post("/api/notes", status_code=201)
def create_note(note: NoteInput, authorization: Optional[str] = Header(default=None)):
    user_id = get_current_user_id(authorization)
    conn = get_db()
    cur = conn.execute(
        "INSERT INTO notes (owner_id, title, content, status) VALUES (?, ?, ?, ?)",
        (user_id, note.title, note.content, note.status),
    )
    conn.commit()
    new_id = cur.lastrowid
    conn.close()
    return {"id": new_id, "owner_id": user_id, **note.dict()}


@app.put("/api/notes/{note_id}")
def update_note(
    note_id: int,
    note: NoteInput,
    authorization: Optional[str] = Header(default=None),
):
    _ = get_current_user_id(authorization)
    conn = get_db()
    # VULNERABILIDADE 5 (IDOR também no UPDATE): altera nota de qualquer usuário
    cur = conn.execute(
        "UPDATE notes SET title = ?, content = ?, status = ? WHERE id = ?",
        (note.title, note.content, note.status, note_id),
    )
    conn.commit()
    conn.close()
    if cur.rowcount == 0:
        raise HTTPException(status_code=404, detail="Nota não encontrada")
    return {"id": note_id, **note.dict()}


@app.delete("/api/notes/{note_id}")
def delete_note(note_id: int, authorization: Optional[str] = Header(default=None)):
    _ = get_current_user_id(authorization)
    conn = get_db()
    # VULNERABILIDADE 5 (IDOR também no DELETE)
    cur = conn.execute("DELETE FROM notes WHERE id = ?", (note_id,))
    conn.commit()
    conn.close()
    if cur.rowcount == 0:
        raise HTTPException(status_code=404, detail="Nota não encontrada")
    return {"deleted": note_id}


# ---------- EXTRAS CLÁSSICOS (RCE REAL / RISCO CRÍTICO) ----------

@app.post("/api/notes/import-yaml")
def import_note_yaml(
    payload: YamlImportRequest,
    authorization: Optional[str] = Header(default=None),
):
    user_id = get_current_user_id(authorization)
    # VULNERABILIDADE 6: Unsafe YAML Deserialization -> RCE real via PyYAML 5.3.1 (CVE-2020-14343)
    # Pego TANTO pelo Trivy (dependência crítica) QUANTO pelo Semgrep (uso inseguro de full_load)
    data = yaml.load(payload.raw_yaml, Loader=yaml.FullLoader)
    conn = get_db()
    cur = conn.execute(
        "INSERT INTO notes (owner_id, title, content, status) VALUES (?, ?, ?, ?)",
        (
            user_id,
            str(data.get("title", "Sem título")),
            str(data.get("content", "")),
            str(data.get("status", "aberta")),
        ),
    )
    conn.commit()
    new_id = cur.lastrowid
    conn.close()
    return {"imported_id": new_id}


@app.get("/api/system/ping")
def ping_host(host: str, authorization: Optional[str] = Header(default=None)):
    _ = get_current_user_id(authorization)
    # VULNERABILIDADE 7: OS Command Injection (pego pelo Semgrep)
    output = subprocess.check_output(f"ping -c 1 {host}", shell=True, text=True)
    return {"output": output}


# ---------- SERVIR FRONT-END ESTÁTICO ----------

app.mount("/static", StaticFiles(directory=FRONTEND_DIR), name="static")


@app.get("/")
def serve_index():
    return FileResponse(FRONTEND_DIR / "index.html")