# -*- coding: utf-8 -*-
"""联测：外层未闭全链路阻断、双会话争用互斥、压测内存红线。

失败测甲：SNF-OPEN 仍停外层未闭时，内层主行不得写入、个数不得上涨。
失败测乙：嵌套展开详情不得把未闭容器误标成内层齐整，有效内层个数必须为 0。
争用失败测：两条会话同时抢抽 NPK-OPEN，链锁串行退回，主行不互相覆盖。
"""
from __future__ import annotations

import json
import os
import resource
import threading

import pytest

from auth import MAX_SESSIONS, _SESSIONS, login
from db import audit, connect, ensure_db
from http_core import MAX_HEX_CHARS, handle
from seed import seed_data
from services import chain_guard
from services import inner_verify_service as inns
from services import nest_expand_service as nests
from services import outersniff_service as snfs
from services.nest_core import (
    expand_nest,
    pack_inner,
    pack_outer,
    scenario_clean,
    scenario_unclosed,
    sniff_outer,
    TYPE_OUTER,
    KIND_NORMAL,
    TYPE_BAG,
    parse_inners,
    MAX_INNER_ITEMS,
)


@pytest.fixture()
def seeded(tmp_path, monkeypatch):
    monkeypatch.setenv("NESTPACK_DATA", str(tmp_path))
    seed_data()
    yield tmp_path


def _count(table: str) -> int:
    with connect() as conn:
        return conn.execute("SELECT COUNT(*) AS c FROM " + table).fetchone()["c"]


def _close_open_sniff() -> None:
    """模拟封尾补齐：SNF-OPEN 闭合标记与状态一起切到已闭。"""
    with connect() as conn:
        conn.execute(
            "UPDATE outer_sniffs SET status='已嗅探', closed_flag='已闭', updated_at=updated_at WHERE sniff_no='SNF-OPEN'"
        )
        conn.commit()


def _legacy_open_job(actor: str = "tester") -> str:
    """直接落一条历史遗留的未闭作业（修复前写口放行时可能产生的数据）。"""
    from db import now_iso
    with connect() as conn:
        conn.execute(
            "INSERT INTO nest_jobs(job_no, sniff_no, claimed_depth, inner_count, status, note, actor, created_at, updated_at) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            ["JOB-OPEN", "SNF-OPEN", 2.0, 9.0, "外层未闭", "legacy-open-job", actor, now_iso(), now_iso()],
        )
        conn.commit()
    return "JOB-OPEN"


# ---------------------------------------------------------------------------
# 失败测甲：外层未闭时内层抽取提交全部退回，主行不写入、个数不上涨
# ---------------------------------------------------------------------------

def test_jia_open_sniff_blocks_inner_insert(seeded):
    assert _count("inner_objects") >= 3
    before = _count("inner_objects")
    job_no = _legacy_open_job()

    payload = {
        "object_no": "OBJ-OPEN-1",
        "job_no": job_no,
        "declared_type": "负载袋",
        "parent_ref": "1",
        "status": "核验通过",
    }
    with pytest.raises(ValueError) as exc:
        inns.create_item(payload, "tester")
    assert "外层未闭" in str(exc.value)
    # 主行一条都不许落库
    assert _count("inner_objects") == before

    # 未闭嗅探上直接建展开作业同样退回
    with pytest.raises(ValueError) as exc2:
        nests.create_item(
            {"job_no": "JOB-OPEN-2", "sniff_no": "SNF-OPEN", "claimed_depth": 2, "inner_count": 3, "status": "草稿"},
            "tester",
        )
    assert "外层未闭" in str(exc2.value)
    assert _count("nest_jobs") == 3  # 只有 seed 两条 + 遗留一条


def test_jia_open_sniff_chain_view_consistent(seeded):
    _legacy_open_job()
    view = inns.chain_view()
    assert view["extraction_allowed"] is False
    open_keys = {s["sniff_no"] for s in view["open_sniffs"]}
    assert "SNF-OPEN" in open_keys
    blocked = {j["job_no"] for j in view["blocked_jobs"]}
    assert "JOB-OPEN" in blocked
    # 三页同源口径
    assert snfs.chain_view()["extraction_allowed"] is False
    assert nests.chain_view()["extraction_allowed"] is False


def test_jia_shadow_objects_kept_out_of_formal_list(seeded):
    job_no = _legacy_open_job()
    # 历史遗留：未闭链路里混进过一条影子内层记录
    from db import now_iso
    with connect() as conn:
        conn.execute(
            "INSERT INTO inner_objects(object_no, job_no, declared_type, parent_ref, status, note, actor, created_at, updated_at) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            ["OBJ-SHADOW", job_no, "负载袋", "1", "待核", "legacy-shadow", "tester", now_iso(), now_iso()],
        )
        conn.commit()
    items = inns.list_items()
    shadow = [it for it in items if it["object_no"] == "OBJ-SHADOW"][0]
    assert shadow["chain_blocked"] is True
    assert shadow["formal"] is False
    assert "外层未闭" in shadow["block_reason"]
    formal_nos = {it["object_no"] for it in inns.formal_items()}
    assert "OBJ-SHADOW" not in formal_nos
    # seed 的 JOB-01 挂在已闭 SNF-01 上，仍是正式行
    assert "OBJ-101" in formal_nos
    overview = chain_guard.chain_overview()
    assert overview["shadow_count"] >= 1


# ---------------------------------------------------------------------------
# 失败测乙：展开详情不得把未闭容器标成内层齐整，个数不预填
# ---------------------------------------------------------------------------

def test_yi_unclosed_expand_has_zero_effective_count(seeded):
    result = expand_nest(scenario_unclosed())
    assert result["expand_ok"] is False
    assert result["status"] == "外层未闭"
    assert result["items"] == []
    assert result["inner_count_effective"] == 0
    # 试档头里声明了 1 个内层，但未闭时绝不能当作齐整
    sniff = sniff_outer(scenario_unclosed())
    assert sniff["status"] == "外层未闭"
    assert sniff["inner_count"] == 1


def test_yi_blocked_job_detail_not_prefilled(seeded):
    _legacy_open_job()
    jobs = nests.list_items()
    open_job = [j for j in jobs if j["job_no"] == "JOB-OPEN"][0]
    assert open_job["chain_blocked"] is True
    assert open_job["effective_inner_count"] == 0
    assert open_job["extraction_allowed"] is False
    # 原始声明 9 个只保留在原始列，有效个数归零，详情不预填
    assert int(float(open_job["inner_count"])) == 9


def test_yi_reconciliation_flags_unclosed_not_neat(seeded):
    _legacy_open_job()
    overview = chain_guard.chain_overview()
    blocked = {j["job_no"]: j for j in overview["blocked_jobs"]}
    assert "JOB-OPEN" in blocked
    assert blocked["JOB-OPEN"]["effective_inner_count"] == 0
    # triage 里必须出现拒抽态与未闭提示，不允许只显示“齐整”
    from services.nest_gate import triage
    text = json.dumps(triage(), ensure_ascii=False)
    assert "外层未闭" in text
    assert "拒抽态" in text


# ---------------------------------------------------------------------------
# 争用失败测：两条会话同时抢抽 NPK-OPEN，互斥退回、主行不覆盖
# ---------------------------------------------------------------------------

def test_contention_two_sessions_both_rejected(seeded):
    job_no = _legacy_open_job()
    before = _count("inner_objects")
    errors: list[str] = []
    barrier = threading.Barrier(2)

    def worker(obj_no: str) -> None:
        barrier.wait()
        try:
            inns.create_item(
                {"object_no": obj_no, "job_no": job_no, "declared_type": "负载袋", "parent_ref": "1", "status": "核验通过"},
                "session-" + obj_no,
            )
        except ValueError as exc:
            errors.append(str(exc))

    t1 = threading.Thread(target=worker, args=("OBJ-RACE-1",))
    t2 = threading.Thread(target=worker, args=("OBJ-RACE-2",))
    t1.start(); t2.start(); t1.join(); t2.join()
    assert len(errors) == 2
    assert all("外层未闭" in e for e in errors)
    assert _count("inner_objects") == before


def test_contention_closed_chain_no_row_overwrite(seeded):
    """闭合链路上双会话抢写同一对象号：唯一约束 + 链锁保证只落一条，内容不被覆盖。"""
    first_done = threading.Event()
    outcomes: list[str] = []

    def first_worker() -> None:
        try:
            inns.create_item(
                {"object_no": "OBJ-RACE-X", "job_no": "JOB-01", "declared_type": "负载袋", "parent_ref": "1",
                 "status": "核验通过", "note": "first-write"},
                "session-a",
            )
            outcomes.append("ok")
        except ValueError:
            outcomes.append("dup")
        finally:
            first_done.set()

    def second_worker() -> None:
        first_done.wait(timeout=10)
        try:
            inns.create_item(
                {"object_no": "OBJ-RACE-X", "job_no": "JOB-01", "declared_type": "容器外壳", "parent_ref": "9",
                 "status": "核验通过", "note": "second-write"},
                "session-b",
            )
            outcomes.append("ok")
        except ValueError:
            outcomes.append("dup")

    t1 = threading.Thread(target=first_worker)
    t2 = threading.Thread(target=second_worker)
    t1.start(); t2.start(); t1.join(); t2.join()
    assert sorted(outcomes) == ["dup", "ok"]
    with connect() as conn:
        rows = conn.execute("SELECT * FROM inner_objects WHERE object_no='OBJ-RACE-X'").fetchall()
    assert len(rows) == 1
    assert rows[0]["note"] == "first-write"  # 后到的争抢被唯一约束退回，没有覆盖主行


def test_contention_concurrent_distinct_objects_closed_chain(seeded):
    """闭合链路下两个不同对象号并发提交，链锁只串行化、不误伤合法抽取。"""
    barrier = threading.Barrier(2)
    errors: list[Exception] = []

    def worker(obj_no: str) -> None:
        barrier.wait()
        try:
            inns.create_item(
                {"object_no": obj_no, "job_no": "JOB-01", "declared_type": "负载袋", "parent_ref": "1", "status": "核验通过"},
                "session",
            )
        except ValueError as exc:
            errors.append(exc)

    t1 = threading.Thread(target=worker, args=("OBJ-C1",))
    t2 = threading.Thread(target=worker, args=("OBJ-C2",))
    t1.start(); t2.start(); t1.join(); t2.join()
    assert errors == []
    with connect() as conn:
        n = conn.execute("SELECT COUNT(*) AS c FROM inner_objects WHERE object_no IN ('OBJ-C1','OBJ-C2')").fetchone()["c"]
    assert n == 2


# ---------------------------------------------------------------------------
# 互斥路线：封尾闭合后两侧才一同切向可抽内层
# ---------------------------------------------------------------------------

def test_mutex_states_never_coexist(seeded):
    _legacy_open_job()
    before = snfs.chain_view()
    assert before["extraction_allowed"] is False
    # 未闭期间提交被退回
    with pytest.raises(ValueError):
        inns.create_item(
            {"object_no": "OBJ-M1", "job_no": "JOB-OPEN", "declared_type": "负载袋", "parent_ref": "1", "status": "草稿"},
            "tester",
        )
    _close_open_sniff()
    after = snfs.chain_view()
    assert after["extraction_allowed"] is True
    assert nests.chain_view()["extraction_allowed"] is True
    assert inns.chain_view()["extraction_allowed"] is True
    # 闭合后同一作业即可正常抽取
    item = inns.create_item(
        {"object_no": "OBJ-M1", "job_no": "JOB-OPEN", "declared_type": "负载袋", "parent_ref": "1", "status": "核验通过"},
        "tester",
    )
    assert item["formal"] is True


def test_jia_orphan_chain_inner_is_shadow_not_formal(seeded):
    # 断链内层：job_no 指向不存在的作业，必须当影子对象，不得混进正式列表
    from db import now_iso
    with connect() as conn:
        conn.execute(
            "INSERT INTO inner_objects(object_no, job_no, declared_type, parent_ref, status, note, actor, created_at, updated_at) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            ["OBJ-ORPHAN", "JOB-GHOST", "负载袋", "1", "草稿", "orphan", "tester", now_iso(), now_iso()],
        )
        conn.commit()
    items = inns.list_items()
    orphan = [it for it in items if it["object_no"] == "OBJ-ORPHAN"][0]
    assert orphan["chain_blocked"] is True
    assert orphan["formal"] is False
    formal_nos = {it["object_no"] for it in inns.formal_items()}
    assert "OBJ-ORPHAN" not in formal_nos
    assert chain_guard.chain_overview()["shadow_count"] >= 1


def test_status_change_cannot_launder_shadow(seeded):
    job_no = _legacy_open_job()
    from db import now_iso
    with connect() as conn:
        cur = conn.execute(
            "INSERT INTO inner_objects(object_no, job_no, declared_type, parent_ref, status, note, actor, created_at, updated_at) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            ["OBJ-DIRTY", job_no, "负载袋", "1", "草稿", "shadow", "tester", now_iso(), now_iso()],
        )
        conn.commit()
        row_id = int(cur.lastrowid)
    with pytest.raises(ValueError) as exc:
        inns.update_status(row_id, "核验通过", "tester")
    assert "外层未闭" in str(exc.value)


# ---------------------------------------------------------------------------
# 压测内存红线：高频未闭畸形包 + 大批量声明，内存水位有界
# ---------------------------------------------------------------------------

def test_pressure_repeated_open_rejects_memory_bounded(seeded):
    job_no = _legacy_open_job()
    rss_before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    for i in range(800):
        with pytest.raises(ValueError):
            inns.create_item(
                {"object_no": "OBJ-FLOOD-%d" % i, "job_no": job_no, "declared_type": "负载袋",
                 "parent_ref": "1", "status": "核验通过"},
                "flooder",
            )
    # 全量退回，库里一条都不涨（seed 三条内层，遗留作业不产生内层）
    assert _count("inner_objects") == 3
    rss_after = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    # ru_maxrss 单调不减，增量红线 40MiB（单位 KiB on Linux）
    assert rss_after - rss_before < 40 * 1024


def test_pressure_session_table_capped(seeded):
    from auth import ensure_users, prune_sessions
    ensure_users()
    saved = dict(_SESSIONS)
    try:
        _SESSIONS.clear()
        for _ in range(MAX_SESSIONS + 500):
            login("admin", "123456")
        assert len(_SESSIONS) <= MAX_SESSIONS
        prune_sessions()
        assert len(_SESSIONS) <= MAX_SESSIONS
    finally:
        _SESSIONS.clear()
        _SESSIONS.update(saved)


def test_pressure_oversized_hex_rejected(seeded):
    token = login("admin", "123456")
    cookies = {"nestpack_session": token}
    body = {"hex": "ab" * (MAX_HEX_CHARS // 2 + 1024), "max_depth": 3}
    st, payload, _ct, _sc, _dc, _redir = handle("POST", "/api/nest/verify", body, cookies, {})
    assert st == 400
    data = json.loads(payload.decode("utf-8"))
    assert "上限" in data["reason"]


def test_pressure_huge_declared_inner_count_bounded():
    # 外层头内层个数是 u16，用最大可表达值触发硬上限路径（MAX_INNER_ITEMS=10000 < 65535）
    body = pack_inner(KIND_NORMAL, TYPE_BAG, 1, 1, b"x")
    blob = pack_outer(TYPE_OUTER, 2, 1, 65535, 1, 0) + body
    result = expand_nest(blob)
    assert result["status"] == "展开失败"
    assert "硬上限" in result["reason"]
    assert len(result.get("items") or []) <= MAX_INNER_ITEMS
    direct = parse_inners(body, 65535)
    assert direct["status"] == "展开失败"
    assert "硬上限" in direct["reason"]
    assert len(direct["items"]) == 0


# ---------------------------------------------------------------------------
# HTTP 层口径：链路口径端点与正式/影子分账
# ---------------------------------------------------------------------------

def test_http_chain_endpoints_and_split(seeded):
    _legacy_open_job()
    from db import now_iso
    with connect() as conn:
        conn.execute(
            "INSERT INTO inner_objects(object_no, job_no, declared_type, parent_ref, status, note, actor, created_at, updated_at) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            ["OBJ-WEB-SHADOW", "JOB-OPEN", "负载袋", "1", "草稿", "web-shadow", "tester", now_iso(), now_iso()],
        )
        conn.commit()
    token = login("admin", "123456")
    cookies = {"nestpack_session": token}

    st, payload, *_ = handle("GET", "/api/chain/guard", None, cookies, {})
    assert st == 200
    guard = json.loads(payload.decode("utf-8"))
    assert guard["extraction_allowed"] is False
    assert {s["sniff_no"] for s in guard["open_sniffs"]} >= {"SNF-OPEN"}

    st, payload, *_ = handle("GET", "/api/inners", None, cookies, {})
    data = json.loads(payload.decode("utf-8"))
    formal_nos = {it["object_no"] for it in data["formal_items"]}
    shadow_nos = {it["object_no"] for it in data["shadow_items"]}
    assert "OBJ-WEB-SHADOW" in shadow_nos
    assert "OBJ-WEB-SHADOW" not in formal_nos

    st, payload, *_ = handle("GET", "/api/inners/chain", None, cookies, {})
    assert st == 200
    assert json.loads(payload.decode("utf-8"))["extraction_allowed"] is False

    # 未登录被拦
    st, *_ = handle("GET", "/api/chain/guard", None, {}, {})
    assert st == 401


def test_http_post_inner_open_chain_returns_400(seeded):
    _legacy_open_job()
    token = login("admin", "123456")
    cookies = {"nestpack_session": token}
    body = {"object_no": "OBJ-WEB-1", "job_no": "JOB-OPEN", "declared_type": "负载袋",
            "parent_ref": "1", "status": "核验通过"}
    st, payload, *_ = handle("POST", "/api/inners", body, cookies, {})
    assert st == 400
    assert "外层未闭" in json.loads(payload.decode("utf-8"))["error"]
