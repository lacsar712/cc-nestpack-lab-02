# -*- coding: utf-8 -*-
"""Framework-agnostic handlers for the nest expand desk."""
from __future__ import annotations

import json
import os
from importlib import import_module
from pathlib import Path

from auth import ensure_users, login, user_of
from db import ensure_db
from seed import seed_data
from session_util import COOKIE, current_user, require_login, require_write
from services.policy import policy_bundle
from services import GATE_MOD, API_MAP

FRONTEND = Path(os.environ.get("LAB_FRONTEND") or str(Path(__file__).resolve().parents[1] / "frontend"))

# 单份试档十六进制上限：默认 1MiB 字节流（2MiB 个十六进制字符），压测畸形包也顶不破内存红线
MAX_HEX_CHARS = int(os.environ.get("NESTPACK_MAX_HEX_CHARS") or str(2 * 1024 * 1024))


def boot() -> None:
    ensure_users()
    ensure_db()
    seed_data()


def json_bytes(data, status: int = 200):
    return status, json.dumps(data, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8"


def html_bytes(name: str):
    path = FRONTEND / name
    if not path.is_file():
        return 404, "not found".encode("utf-8"), "text/plain"
    return 200, path.read_text(encoding="utf-8").encode("utf-8"), "text/html; charset=utf-8"


def static_bytes(rel: str):
    base = FRONTEND.resolve()
    target = (FRONTEND / rel).resolve()
    if not str(target).startswith(str(base)) or not target.is_file():
        return 404, b"not found", "text/plain"
    ctype = "application/octet-stream"
    if target.suffix == ".css":
        ctype = "text/css; charset=utf-8"
    elif target.suffix == ".js":
        ctype = "application/javascript; charset=utf-8"
    return 200, target.read_bytes(), ctype


def _max_depth(body: dict | None):
    raw = (body or {}).get("max_depth")
    if raw in (None, ""):
        return 3, None
    try:
        return int(float(raw)), None
    except (TypeError, ValueError):
        return None, "允许深度不是整数"


def _blob_from_body(body: dict | None):
    from services.nest_core import decode_hex
    raw_hex = str((body or {}).get("hex") or "")
    if len(raw_hex) > MAX_HEX_CHARS:
        return None, "试档超过上限 " + str(MAX_HEX_CHARS) + " 个十六进制字符，已按内存红线拒收"
    decoded = decode_hex(raw_hex)
    if decoded.get("status") != "成功":
        return None, decoded.get("reason") or "十六进制无法解码"
    return decoded["data"], None


def handle(method: str, path: str, body: dict | None, cookies: dict, headers: dict, path_params: dict | None = None):
    class Req:
        pass

    req = Req()
    req.cookies = cookies or {}
    req.headers = headers or {}
    req.json_body = body or {}
    req.query = {}
    if "?" in path:
        path, query = path.split("?", 1)
        for part in query.split("&"):
            if "=" in part:
                key, value = part.split("=", 1)
                req.query[key] = value

    def _user():
        return current_user(req)

    if method == "GET" and path == "/login":
        return html_bytes("login.html") + (None, None, None)
    if method == "GET" and path in ("/", ""):
        if not _user():
            return 302, b"", "text/plain", None, None, "/login"
        from services import FIRST_PAGE
        return html_bytes(FIRST_PAGE + ".html") + (None, None, None)
    if method == "GET" and path.endswith(".html"):
        if not _user():
            return 302, b"", "text/plain", None, None, "/login"
        return html_bytes(path.lstrip("/")) + (None, None, None)
    if method == "GET" and path.startswith("/static/"):
        return static_bytes(path[len("/static/"):]) + (None, None, None)
    if method == "POST" and path == "/api/login":
        token = login(str((body or {}).get("username") or ""), str((body or {}).get("password") or ""))
        if not token:
            return json_bytes({"error": "用户名或密码错误"}, 401) + (None, None, None)
        status, payload, ctype = json_bytes({"ok": True, "user": user_of(token), "token": token})
        return status, payload, ctype, (COOKIE, token), None, None
    if method == "POST" and path == "/api/logout":
        return json_bytes({"ok": True}) + (None, COOKIE, None)
    if method == "GET" and path == "/api/me":
        try:
            user = require_login(req)
        except PermissionError:
            return json_bytes({"error": "未登录"}, 401) + (None, None, None)
        return json_bytes({"user": user}) + (None, None, None)
    if method == "GET" and path == "/api/policy":
        try:
            require_login(req)
        except PermissionError:
            return json_bytes({"error": "未登录"}, 401) + (None, None, None)
        return json_bytes(policy_bundle()) + (None, None, None)

    gate = import_module("services." + GATE_MOD)
    if method == "GET" and path.startswith("/api/gate/snapshot"):
        try:
            require_login(req)
        except PermissionError:
            return json_bytes({"error": "未登录"}, 401) + (None, None, None)
        return json_bytes(gate.snapshot(req.query.get("ref") or "")) + (None, None, None)
    if method == "GET" and path == "/api/gate/triage":
        try:
            require_login(req)
        except PermissionError:
            return json_bytes({"error": "未登录"}, 401) + (None, None, None)
        return json_bytes(gate.triage()) + (None, None, None)
    if method == "GET" and path == "/api/gate/board":
        try:
            require_login(req)
        except PermissionError:
            return json_bytes({"error": "未登录"}, 401) + (None, None, None)
        return json_bytes(gate.board()) + (None, None, None)
    if method == "POST" and path == "/api/gate/seal-check":
        try:
            require_login(req)
        except PermissionError:
            return json_bytes({"error": "未登录"}, 401) + (None, None, None)
        return json_bytes(gate.seal_check(str((body or {}).get("rpt_no") or ""))) + (None, None, None)
    if method == "GET" and path == "/api/nest/layout":
        try:
            require_login(req)
        except PermissionError:
            return json_bytes({"error": "未登录"}, 401) + (None, None, None)
        from services.nest_core import layout_notes
        return json_bytes({"notes": layout_notes()}) + (None, None, None)
    if path.startswith("/api/nest/") and method == "POST":
        try:
            require_login(req)
        except PermissionError:
            return json_bytes({"error": "未登录"}, 401) + (None, None, None)
        from services import nest_core
        action = path.rsplit("/", 1)[-1]
        if action in {"sniff", "expand", "depth", "verify", "report"}:
            blob, err = _blob_from_body(body)
            if err:
                return json_bytes({"status": "失败", "reason": err}, 400) + (None, None, None)
            max_depth, depth_err = _max_depth(body)
            if depth_err:
                return json_bytes({"status": "失败", "reason": depth_err}, 400) + (None, None, None)
            if action == "sniff":
                result = nest_core.sniff_outer(blob)
            elif action == "expand":
                result = nest_core.expand_nest(blob, max_depth=max_depth)
            elif action == "depth":
                result = nest_core.depth_gate_view(blob, max_depth=max_depth)
            elif action == "verify":
                result = nest_core.verify_inners(blob, max_depth=max_depth)
            else:
                result = nest_core.report_view(blob, max_depth=max_depth)
            return json_bytes(result) + (None, None, None)
        return json_bytes({"error": "未知嵌套动作"}, 404) + (None, None, None)

    # 全链路口径：外层嗅探卡片 / 嵌套展开详情 / 内层核验列表共用同一份未闭阻断视图
    if method == "GET" and path == "/api/chain/guard":
        try:
            require_login(req)
        except PermissionError:
            return json_bytes({"error": "未登录"}, 401) + (None, None, None)
        from services.chain_guard import chain_overview
        return json_bytes(chain_overview()) + (None, None, None)
    if method == "POST" and path == "/api/chain/flush-blocks":
        try:
            user = require_write(req)
        except PermissionError as exc:
            return json_bytes({"error": str(exc)}, 403) + (None, None, None)
        from services.chain_guard import flush_blocks
        return json_bytes({"flushed": flush_blocks(), "actor": user["username"]}) + (None, None, None)
    for chain_slug, chain_fn in (
        ("outersniffs", "chain_view"),
        ("nestjobs", "chain_view"),
        ("inners", "chain_view"),
    ):
        if method == "GET" and path == "/api/" + chain_slug + "/chain":
            try:
                require_login(req)
            except PermissionError:
                return json_bytes({"error": "未登录"}, 401) + (None, None, None)
            svc = import_module("services." + API_MAP[chain_slug])
            return json_bytes(getattr(svc, chain_fn)()) + (None, None, None)

    for slug, mod_name in API_MAP.items():
        base = "/api/" + slug
        if path == base and method == "GET":
            try:
                require_login(req)
            except PermissionError:
                return json_bytes({"error": "未登录"}, 401) + (None, None, None)
            svc = import_module("services." + mod_name)
            all_items = svc.list_items()
            payload: dict = {"items": all_items}
            # 内层核验：正式列表与未闭影子对象分账，影子不得混进正式列表
            if slug == "inners":
                payload["formal_items"] = [it for it in all_items if it.get("formal")]
                payload["shadow_items"] = [it for it in all_items if it.get("chain_blocked")]
            return json_bytes(payload) + (None, None, None)
        if path == base + "/summary" and method == "GET":
            try:
                require_login(req)
            except PermissionError:
                return json_bytes({"error": "未登录"}, 401) + (None, None, None)
            svc = import_module("services." + mod_name)
            return json_bytes(svc.summarize()) + (None, None, None)
        if path == base and method == "POST":
            try:
                user = require_write(req)
            except PermissionError as exc:
                return json_bytes({"error": str(exc)}, 403) + (None, None, None)
            svc = import_module("services." + mod_name)
            try:
                item = svc.create_item(body or {}, user["username"])
            except ValueError as exc:
                return json_bytes({"error": str(exc)}, 400) + (None, None, None)
            return json_bytes({"item": item}) + (None, None, None)
        if path.startswith(base + "/") and path.endswith("/status") and method == "POST":
            try:
                user = require_write(req)
            except PermissionError as exc:
                return json_bytes({"error": str(exc)}, 403) + (None, None, None)
            parts = path.strip("/").split("/")
            try:
                item_id = int(parts[2])
            except (IndexError, ValueError):
                return json_bytes({"error": "bad id"}, 400) + (None, None, None)
            svc = import_module("services." + mod_name)
            try:
                item = svc.update_status(item_id, str((body or {}).get("status") or ""), user["username"])
            except ValueError as exc:
                return json_bytes({"error": str(exc)}, 400) + (None, None, None)
            return json_bytes({"item": item}) + (None, None, None)
    return 404, b"not found", "text/plain", None, None, None
