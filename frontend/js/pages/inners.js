/* 嵌套展开对抗台 · 内层对象核验 */
(function () {
  const api = "/api/inners";
  const title = "内层对象核验";
  let chainData = null;
  async function refreshChain() {
    chainData = await NP.mountChainGuard("inners", "inners", "chain-banner", "action-form");
  }
  async function refresh() {
    const rows = await NP.get(api);
    const all = rows.items || [];
    // 正式列表只放外层已闭链路的内层主行，未闭影子对象单独挂账，严禁混入
    const formal = rows.formal_items || all.filter((it) => it.formal);
    const shadows = rows.shadow_items || all.filter((it) => it.chain_blocked);
    NP.renderTable(document.getElementById("data-table"), formal,
      ['id', 'status', 'object_no', 'job_no', 'declared_type', 'block_reason', 'brief']);
    NP.renderTable(document.getElementById("shadow-table"), shadows,
      ['id', 'status', 'object_no', 'job_no', 'block_reason', 'brief']);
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
        const out = await NP.post("/api/nest/verify", body);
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
