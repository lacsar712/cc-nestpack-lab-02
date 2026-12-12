/* 嵌套展开对抗台 · 嵌套展开 */
(function () {
  const api = "/api/nestjobs";
  const title = "嵌套展开";
  let chainData = null;
  async function refreshChain() {
    chainData = await NP.mountChainGuard("nestjobs", "nestjobs", "chain-banner", "action-form");
  }
  async function refresh() {
    const rows = await NP.get(api);
    const items = (rows.items || []).map((row) => {
      // 未闭作业：展开详情不准预填内层个数，有效个数一律显示 0
      if (row.chain_blocked) {
        row.inner_count = 0;
        row.inner_count_note = "外层未闭，声明个数不预填（有效=0）";
      } else {
        row.inner_count_note = "已闭可抽，个数=" + row.inner_count;
      }
      return row;
    });
    NP.renderTable(document.getElementById("data-table"), items,
      ['id', 'status', 'job_no', 'sniff_no', 'inner_count', 'effective_inner_count', 'inner_count_note', 'block_reason', 'brief']);
    const sum = await NP.get(api + "/summary");
    document.getElementById("summary-box").textContent = JSON.stringify(sum, null, 2);
    await refreshChain();
  }
  function bind() {
    NP.wireChrome();
    document.getElementById("btn-refresh").onclick = () => refresh().catch((e) => NP.flash(e, true));
    document.getElementById("action-form").onsubmit = async (e) => {
      e.preventDefault();
      try {
        const fd = new FormData(e.target);
        const body = {};
        fd.forEach((v, k) => { body[k] = v; });
        await NP.post(api, body);
        NP.flash(title + "已写入", false);
        e.target.reset();
        await refresh();
      } catch (ex) { NP.flash(ex, true); }
    };
    document.getElementById("btn-cross").onclick = async () => {
      try {
        const ref = document.getElementById("cross-ref").value.trim();
        const out = await NP.get("/api/gate/snapshot?ref=" + encodeURIComponent(ref));
        document.getElementById("cross-out").textContent = JSON.stringify(out, null, 2);
        NP.renderReadiness(document.getElementById("readiness-box"), out.readiness);
      } catch (ex) { NP.flash(ex, true); }
    };

    const bp = document.getElementById("btn-probe");
    if (bp) bp.onclick = async () => {
      try {
        const body = {
          hex: document.getElementById("probe-hex").value.trim(),
          max_depth: document.getElementById("max-depth").value
        };
        const out = await NP.post("/api/nest/expand", body);
        // 外层未闭时试档探测同样不给内层个数，只回拒抽结论
        document.getElementById("probe-out").textContent = JSON.stringify(out, null, 2);
      } catch (ex) { NP.flash(ex, true); }
    };

  }
  function start() {
    bind();
    setTimeout(async () => {
      try { await NP.boot(title); await refresh(); }
      catch (e) { NP.flash(e, true); }
    }, 50);
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start);
  else start();
})();
