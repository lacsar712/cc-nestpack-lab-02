# -*- coding: utf-8 -*-
"""嵌套链闭合门闩：外层未闭态全链路唯一口径。

外层嗅探闭合状态仍为“外层未闭”时：
- 任何内层抽取提交（内层对象核验写口）一律退回，不落主行；
- 嵌套展开作业写口同样退回，展开详情不准预填内层个数；
- 外层嗅探卡片、嵌套展开详情、内层对象核验列表共用本模块的判定与提示文案，
  未闭拒抽态与可抽内层态互斥，严禁并写。

另外暴露进程级链锁 CHAIN_LOCK，把“查闭合态 → 写主行”的检查与插入串行化，
双会话同时争抢同一未闭容器时不会出现主行互相覆盖、计数失准。
"""
from __future__ import annotations

import threading
from collections import deque
from contextlib import contextmanager
from typing import Any, Iterator

from db import connect, now_iso

# 外层未闭的唯一状态口径
OPEN_STATUS = "外层未闭"
# 闭合标记列里表示未闭的取值（兼容历史数据的标记写法）
OPEN_CLOSED_FLAGS = ("外层未闭", "未闭", "0", "")
# 链锁：所有内层抽取/展开作业写口共用，check-then-insert 全程持锁
CHAIN_LOCK = threading.RLock()

# 阻断事件有界环形缓冲：高频压测下拒绝不写盘，内存恒定；按需 flush 进 audit_log
_BLOCK_EVENTS: deque = deque(maxlen=200)
_BLOCK_LOCK = threading.Lock()

# 统一提示文案（三页共用，禁止各写各的）
BLOCK_OPEN_SNIFF = "外层未闭阻断：嗅探{sniff}（包{pack}）仍为外层未闭，封尾未闭合，禁止抽取内层"
BLOCK_OPEN_JOB = "外层未闭阻断：作业{job} 关联嗅探{sniff} 仍为外层未闭，内层抽取提交全部退回"
BLOCK_NO_SNIFF = "外层未闭阻断：嗅探{sniff} 不存在，链路不完整，禁止抽取内层"
BLOCK_NO_JOB = "外层未闭阻断：作业{job} 不存在，链路不完整，禁止抽取内层"


def record_block(table: str, action: str, reason: str, actor: str) -> None:
    """记一条阻断事件进有界缓冲，不落盘（压测内存红线靠 maxlen 保证）。"""
    with _BLOCK_LOCK:
        _BLOCK_EVENTS.append({
            "table_name": table,
            "action": action,
            "detail": reason,
            "actor": actor or "system",
            "created_at": now_iso(),
        })


def recent_blocks(limit: int = 50) -> list[dict[str, Any]]:
    with _BLOCK_LOCK:
        events = list(_BLOCK_EVENTS)
    return events[-limit:]


def flush_blocks() -> int:
    """把缓冲里的阻断事件落进 audit_log，返回落库条数。"""
    with _BLOCK_LOCK:
        events = list(_BLOCK_EVENTS)
        _BLOCK_EVENTS.clear()
    if not events:
        return 0
    with connect() as conn:
        conn.executemany(
            "INSERT INTO audit_log(table_name, row_id, action, detail, actor, created_at) VALUES (?,?,?,?,?,?)",
            [(e["table_name"], 0, e["action"], e["detail"], e["actor"], e["created_at"]) for e in events],
        )
        conn.commit()
    return len(events)


@contextmanager
def chain_lock() -> Iterator[None]:
    """串行化内层抽取相关写口的检查与落库。"""
    CHAIN_LOCK.acquire()
    try:
        yield
    finally:
        CHAIN_LOCK.release()


def _is_open_row(row: Any) -> bool:
    if row is None:
        return False
    if str(row["status"] or "").strip() == OPEN_STATUS:
        return True
    flag = str(row["closed_flag"] or "").strip()
    return flag in OPEN_CLOSED_FLAGS


def get_sniff(conn: Any, sniff_no: str) -> dict[str, Any] | None:
    key = (sniff_no or "").strip()
    if not key:
        return None
    row = conn.execute(
        "SELECT * FROM outer_sniffs WHERE sniff_no=? ORDER BY id DESC LIMIT 1",
        (key,),
    ).fetchone()
    return dict(row) if row else None


def get_job(conn: Any, job_no: str) -> dict[str, Any] | None:
    key = (job_no or "").strip()
    if not key:
        return None
    row = conn.execute(
        "SELECT * FROM nest_jobs WHERE job_no=? ORDER BY id DESC LIMIT 1",
        (key,),
    ).fetchone()
    return dict(row) if row else None


def sniff_is_open(sniff_no: str) -> tuple[bool, dict[str, Any] | None]:
    """返回 (是否外层未闭, 嗅探行)。嗅探缺失也按不可抽取处理，由调用方区分文案。"""
    with connect() as conn:
        row = get_sniff(conn, sniff_no)
    if row is None:
        return True, None
    return _is_open_row(row), row


def block_reason_for_sniff(sniff_no: str) -> str | None:
    """外层未闭（含嗅探缺失）时返回统一阻断文案，闭合返回 None。"""
    open_row, row = sniff_is_open(sniff_no)
    if not open_row:
        return None
    if row is None:
        return BLOCK_NO_SNIFF.format(sniff=sniff_no)
    return BLOCK_OPEN_SNIFF.format(
        sniff=row.get("sniff_no") or sniff_no,
        pack=row.get("pack_code") or "未知",
    )


def block_reason_for_job(job_no: str) -> tuple[str | None, dict[str, Any] | None, dict[str, Any] | None]:
    """沿 作业→嗅探 链路判定。返回 (阻断文案或None, 作业行, 嗅探行)。"""
    with connect() as conn:
        job = get_job(conn, job_no)
        if job is None:
            return BLOCK_NO_JOB.format(job=job_no), None, None
        sniff = get_sniff(conn, str(job.get("sniff_no") or ""))
    if sniff is None:
        return BLOCK_NO_SNIFF.format(sniff=job.get("sniff_no") or "未知"), job, None
    if _is_open_row(sniff):
        return (
            BLOCK_OPEN_JOB.format(
                job=job.get("job_no") or job_no,
                sniff=sniff.get("sniff_no") or "",
            ),
            job,
            sniff,
        )
    return None, job, sniff


def job_chain_map(job_nos: list[str]) -> dict[str, dict[str, Any]]:
    """批量取作业→嗅探链路，列表渲染时一次查库，避免逐行重复连接。

    返回 {job_no: {"blocked": bool, "reason": str, "sniff": row|None}}
    """
    keys = sorted({str(k or "").strip() for k in job_nos if str(k or "").strip()})
    if not keys:
        return {}
    holders = ",".join("?" for _ in keys)
    out: dict[str, dict[str, Any]] = {}
    with connect() as conn:
        job_rows = conn.execute(
            "SELECT * FROM nest_jobs WHERE job_no IN (" + holders + ")",
            keys,
        ).fetchall()
        jobs = [dict(r) for r in job_rows]
        sniff_keys = sorted({str(j.get("sniff_no") or "").strip() for j in jobs if j.get("sniff_no")})
        sniff_map: dict[str, dict[str, Any]] = {}
        if sniff_keys:
            sh = ",".join("?" for _ in sniff_keys)
            sniff_rows = conn.execute(
                "SELECT * FROM outer_sniffs WHERE sniff_no IN (" + sh + ")",
                sniff_keys,
            ).fetchall()
            for r in sniff_rows:
                sniff_map[str(dict(r).get("sniff_no") or "")] = dict(r)
    for job in jobs:
        jno = str(job.get("job_no") or "")
        sniff = sniff_map.get(str(job.get("sniff_no") or ""))
        if sniff is None:
            out[jno] = {"blocked": True, "reason": BLOCK_NO_SNIFF.format(sniff=job.get("sniff_no") or "未知"), "sniff": None}
        elif _is_open_row(sniff):
            out[jno] = {
                "blocked": True,
                "reason": BLOCK_OPEN_JOB.format(job=jno, sniff=sniff.get("sniff_no") or ""),
                "sniff": sniff,
            }
        else:
            out[jno] = {"blocked": False, "reason": "", "sniff": sniff}
    # 库里内层行引用了不存在的作业：断链影子对象，按不可抽取处理，不得进正式列表
    for key in keys:
        if key not in out:
            out[key] = {"blocked": True, "reason": BLOCK_NO_JOB.format(job=key), "sniff": None}
    return out


def list_open_sniffs(limit: int = 200) -> list[dict[str, Any]]:
    """当前仍处外层未闭的嗅探卡片（外层嗅探页阻断横幅数据源）。"""
    with connect() as conn:
        rows = conn.execute(
            "SELECT * FROM outer_sniffs WHERE status=? OR closed_flag IN (?,?) "
            "ORDER BY id DESC LIMIT ?",
            (OPEN_STATUS, "未闭", "0", limit),
        ).fetchall()
    out = []
    for row in rows:
        item = dict(row)
        item["block_reason"] = BLOCK_OPEN_SNIFF.format(
            sniff=item.get("sniff_no") or "",
            pack=item.get("pack_code") or "未知",
        )
        out.append(item)
    return out


def blocked_inner_rows(limit: int = 500) -> list[dict[str, Any]]:
    """影子对象：作业链路外层未闭（含断链）却混入库中的内层主行，不进正式列表。"""
    with connect() as conn:
        rows = conn.execute(
            "SELECT io.*, nj.sniff_no AS chain_sniff, os.status AS sniff_status, os.closed_flag AS closed_flag "
            "FROM inner_objects io "
            "LEFT JOIN nest_jobs nj ON io.job_no = nj.job_no "
            "LEFT JOIN outer_sniffs os ON nj.sniff_no = os.sniff_no "
            "ORDER BY io.id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    shadows: list[dict[str, Any]] = []
    for row in rows:
        item = dict(row)
        sniff_status = str(item.get("sniff_status") or "").strip()
        flag = str(item.get("closed_flag") or "").strip()
        if sniff_status == OPEN_STATUS or flag in OPEN_CLOSED_FLAGS or not item.get("chain_sniff"):
            item["chain_blocked"] = True
            item["block_reason"] = (
                BLOCK_OPEN_JOB.format(
                    job=item.get("job_no") or "",
                    sniff=item.get("chain_sniff") or "缺失",
                )
                if item.get("chain_sniff")
                else BLOCK_NO_JOB.format(job=item.get("job_no") or "")
            )
            shadows.append(item)
    return shadows


def chain_overview() -> dict[str, Any]:
    """三页共用的链路口径：未闭清单 + 受牵连作业 + 影子对象 + 互斥态说明。"""
    open_sniffs = list_open_sniffs()
    open_keys = {str(item.get("sniff_no") or "") for item in open_sniffs}
    blocked_jobs: list[dict[str, Any]] = []
    with connect() as conn:
        job_rows = conn.execute(
            "SELECT * FROM nest_jobs ORDER BY id DESC LIMIT 500"
        ).fetchall()
        for row in job_rows:
            job = dict(row)
            if str(job.get("sniff_no") or "") in open_keys:
                # 未闭作业：有效内层个数一律为 0，预填数不作数
                job["effective_inner_count"] = 0
                job["chain_blocked"] = True
                job["block_reason"] = BLOCK_OPEN_JOB.format(
                    job=job.get("job_no") or "",
                    sniff=job.get("sniff_no") or "",
                )
                blocked_jobs.append(job)
    shadows = blocked_inner_rows()
    return {
        "open_status": OPEN_STATUS,
        "extraction_allowed": len(open_sniffs) == 0 and len(blocked_jobs) == 0,
        "open_sniffs": open_sniffs,
        "blocked_jobs": blocked_jobs,
        "shadow_objects": shadows,
        "shadow_count": len(shadows),
        "recent_blocks": recent_blocks(20),
        "rule": "封尾闭合前核验列表与展开详情同为未闭拒抽态；闭合后两侧才一同切向可抽内层，两种状态互斥不并写",
    }
