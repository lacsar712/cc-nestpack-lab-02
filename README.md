# 嵌套展开对抗台（cc-nestpack-lab）

系统与存储 · 嵌套容器展开对抗。主链是包册、外层嗅探、嵌套展开、深度闸、内层核验、展开对抗报告、封存放行。

## 登录

- 地址：http://127.0.0.1:15500/login
- 值班写口：admin / 123456
- 只读观察：observer / 123456

## 页面

包册登记 → 外层嗅探 → 嵌套展开 → 深度闸 → 内层对象核验 → 展开对抗报告 → 封存放行

右侧苔绿抽屉切换七个页面，不是左侧轨，也不是底栏。

## 试档

`backend/fixtures` 里有正常包、嵌套过深、内层伪装、外层未闭、循环嵌套。容器标记是 `NEST1`。

## 本地

```powershell
cd backend
$env:PYTHONPATH = (Get-Location).Path
$env:NESTPACK_DATA = "$pwd\..\data"
python -m pytest ..\tests -q
```

## 容器

```powershell
docker compose up -d --build
```

端口 15500。技术栈是 Sanic，多 HTML 真翻页，SQLite。

## 外层闭合门闩（未闭拒抽）

封尾未补齐、外层嗅探仍处“外层未闭”时，内层抽取入口全链路退回，口径唯一、两态互斥：

- 内层对象核验写口（`POST /api/inners`）与嵌套展开写口（`POST /api/nestjobs`）一律 400 退回，内层主行不落库、展开详情不预填内层个数（有效个数=0）。
- 外层嗅探卡片、嵌套展开详情、内层对象核验列表共用 `services/chain_guard.py` 的同一份判定，未闭拒抽态与可抽内层态严禁并写；封尾闭合后三页才一同切向可抽内层。
- 未闭或断链衍生的内层记录标为影子对象（`formal=false`），只进 `shadow_items`，不混进正式列表。
- 检查与落库共用进程级链锁 `CHAIN_LOCK`，双会话并发抢抽同一未闭容器时串行退回，主行不互相覆盖；同对象号唯一约束兜底。
- 压测内存红线：单份试档十六进制受 `NESTPACK_MAX_HEX_CHARS`（默认 2MiB 字符）限制，内层解析条数受 `MAX_INNER_ITEMS` 限制，阻断事件走进程内有界环形缓冲（`deque(maxlen=200)`，可用 `POST /api/chain/flush-blocks` 归档），会话表受 `MAX_SESSIONS` 上限约束。
- 链路口径查询：`GET /api/chain/guard` 与各页 `GET /api/{outersniffs,nestjobs,inners}/chain`。

