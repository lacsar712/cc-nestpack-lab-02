# -*- coding: utf-8 -*-
from __future__ import annotations

import secrets

from db import connect, ensure_db

_SESSIONS: dict[str, dict] = {}
DEFAULT_PASS = "123456"
# 会话表硬上限：高频登录压测下最旧会话先淘汰，内存水位不随请求数线性上涨
MAX_SESSIONS = 2000


def ensure_users() -> None:
    ensure_db()
    with connect() as conn:
        count = conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"]
        if count:
            return
        conn.execute(
            "INSERT INTO users(username, password, role) VALUES (?,?,?)",
            ("admin", DEFAULT_PASS, "dispatcher"),
        )
        conn.execute(
            "INSERT INTO users(username, password, role) VALUES (?,?,?)",
            ("observer", DEFAULT_PASS, "observer"),
        )
        conn.commit()


def login(username: str, password: str) -> str | None:
    with connect() as conn:
        row = conn.execute(
            "SELECT username, role, password FROM users WHERE username=?",
            (username,),
        ).fetchone()
    if not row or row["password"] != password:
        return None
    token = secrets.token_hex(16)
    # 超过红线先淘汰最早会话（dict 按插入序），保证 _SESSIONS 有界
    while len(_SESSIONS) >= MAX_SESSIONS:
        oldest = next(iter(_SESSIONS))
        _SESSIONS.pop(oldest, None)
    _SESSIONS[token] = {"username": row["username"], "role": row["role"]}
    return token


def prune_sessions() -> None:
    """强制把会话表压回红线内（压测/测试也可主动调用）。"""
    while len(_SESSIONS) > MAX_SESSIONS:
        oldest = next(iter(_SESSIONS))
        _SESSIONS.pop(oldest, None)


def user_of(token: str | None) -> dict | None:
    if not token:
        return None
    return _SESSIONS.get(token)
