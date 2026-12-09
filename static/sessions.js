/* Active Sessions Monitor — dashboard controller. */
(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const esc = (s) =>
    String(s ?? "").replace(/[&<>"']/g, (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  let latest = null;
  let filter = "";

  const scopeCell = (s) =>
    `<span class="dot s-${esc(s)}"></span><span class="dim">${esc(s)}</span>`;

  const fmtTime = (iso) => {
    if (!iso) return "—";
    const d = new Date(iso);
    return isNaN(d) ? String(iso).slice(0, 19).replace("T", " ") : d.toLocaleString();
  };

  const fmtIdle = (sec) => {
    if (sec === null || sec === undefined) return "—";
    if (sec < 60) return sec + "s";
    if (sec < 3600) return Math.floor(sec / 60) + "m";
    return Math.floor(sec / 3600) + "h";
  };

  /* ---------- tabs ---------- */
  const tabs = [...document.querySelectorAll(".tab")];
  tabs.forEach((t) =>
    t.addEventListener("click", () => {
      tabs.forEach((o) => {
        o.setAttribute("aria-selected", String(o === t));
        $(o.dataset.panel).classList.toggle("panel-hidden", o !== t);
      });
    }));

  /* ---------- renderers ---------- */
  function renderLogons(d) {
    const rows = d.logonSessions || [];
    $("logon-rows").innerHTML = rows.length
      ? rows.map((s) => {
          const remote = s.typeNum === 10 || s.typeNum === 3;
          return `<tr>
            <td><span class="ip">${esc(s.account || "?")}</span></td>
            <td><span class="chip ${remote ? "c-warn" : "c-good"}">${esc(s.type)}</span></td>
            <td class="dim">${esc(fmtTime(s.startTime))}</td>
            <td class="faint">${esc(s.logonId)}</td>
          </tr>`;
        }).join("")
      : `<tr><td colspan="4"><div class="empty">No sign-in sessions readable. Launch elevated to see them.</div></td></tr>`;
  }

  function renderProcs(d) {
    const rows = d.processes || [];
    $("proc-rows").innerHTML = rows.length
      ? rows.map((p) => `<tr>
          <td><span class="ip">${esc(p.proc)}</span> <span class="faint">${esc(p.pid)}</span></td>
          <td>${Object.entries(p.scopes).map(([k, v]) =>
            `<span class="chip ${k === "zerotier" ? "c-zt" : "c-net"}">${esc(k)} ${esc(v)}</span>`).join(" ")}</td>
          <td class="num">${esc(p.count)}</td>
        </tr>`).join("")
      : `<tr><td colspan="3"><div class="empty">No outbound connections.</div></td></tr>`;
  }

  // Which of this PC's interfaces a connection uses: the door it came through.
  const VIA = { zt: "ZeroTier", vpn: "other VPN", lan: "local network",
                virtual: "virtual machine", loopback: "this PC", other: "unknown" };

  function renderConns(d) {
    let rows = d.established || [];
    if (filter) {
      const f = filter.toLowerCase();
      rows = rows.filter((r) =>
        [r.remote, r.local, r.proc, String(r.rport), String(r.lport)]
          .some((v) => String(v || "").toLowerCase().includes(f)));
    }
    $("c-conns").textContent = (d.established || []).length;
    $("conn-rows").innerHTML = rows.length
      ? rows.map((r) => {
          const isIn = r.direction === "inbound";
          return `<tr>
          <td>${scopeCell(r.scope)}</td>
          <td><span class="ip ${isIn ? "hot" : ""}">${esc(r.remote)}</span>
            ${isIn ? `<span class="chip c-warn">inbound</span>` : ""}
            ${r.unlistened ? `<span class="chip c-warn" title="Nothing is listening on this port now">no listener</span>` : ""}</td>
          <td class="num"><span class="port">${esc(r.rport)}</span>
            ${r.service ? `<span class="chip c-warn">${esc(r.service)}</span>` : ""}</td>
          <td class="dim">${esc(r.local)}:${esc(r.lport)}</td>
          <td><span class="chip ${r.via === "zt" ? "c-zt" : ""}">${esc(VIA[r.via] || r.via || "?")}</span></td>
          <td>${esc(r.proc)}</td>
          <td class="num faint">${esc(r.pid)}</td>
        </tr>`;
        }).join("")
      : `<tr><td colspan="7"><div class="empty">${filter ? "Nothing matches that filter." : "No established connections."}</div></td></tr>`;
  }

  function renderListen(d) {
    const rows = d.listening || [];
    $("c-listen").textContent = rows.length;
    $("listen-rows").innerHTML = rows.length
      ? rows.map((r) => `<tr>
          <td><span class="addr-dim">${esc(r.local)}</span></td>
          <td class="num"><span class="port">${esc(r.lport)}</span></td>
          <td>${r.service ? `<span class="chip c-warn">${esc(r.service)}</span>` : `<span class="faint">—</span>`}</td>
          <td class="dim">${esc(r.proc)}</td>
          <td>${r.exposed
            ? `<span class="chip c-warn">reachable</span>`
            : `<span class="chip c-good">local only</span>`}</td>
        </tr>`).join("")
      : `<tr><td colspan="5"><div class="empty">Nothing is listening.</div></td></tr>`;
  }

  function renderShares(d) {
    const s = d.smbSessions || [];
    $("c-shares").textContent = s.length;
    $("smb-rows").innerHTML = s.length
      ? s.map((r) => `<tr>
          <td><span class="ip ${r.onZt ? "hot" : ""}">${esc(r.clientIp)}</span>
            ${r.onZt ? `<span class="chip c-crit">zerotier</span>` : ""}</td>
          <td class="dim">${esc(r.clientUser)}</td>
          <td class="num">${esc(r.numOpens)}</td>
          <td class="num dim">${esc(fmtIdle(r.secondsIdle))}</td>
        </tr>`).join("")
      : `<tr><td colspan="4"><div class="empty">Nobody has a file-share session open.</div></td></tr>`;

    const f = d.smbOpenFiles || [];
    $("smbfile-rows").innerHTML = f.length
      ? f.map((r) => `<tr>
          <td style="overflow-wrap:anywhere">${esc(r.path)}</td>
          <td class="dim">${esc(r.clientUser)}</td>
          <td class="dim">${esc(r.clientIp)}</td>
        </tr>`).join("")
      : `<tr><td colspan="3"><div class="empty">No files are held open remotely.</div></td></tr>`;

    const sh = d.smbShares || [];
    $("share-rows").innerHTML = sh.length
      ? sh.map((r) => `<tr>
          <td><span class="ip">${esc(r.name)}</span></td>
          <td class="dim" style="overflow-wrap:anywhere">${esc(r.path)}</td>
          <td class="faint">${esc(r.type)}</td>
        </tr>`).join("")
      : `<tr><td colspan="3"><div class="empty">This PC offers no shares (or needs admin to list them).</div></td></tr>`;
  }

  function renderRdp(d) {
    const rows = d.rdpEvents || [];
    $("c-remote").textContent = rows.length;
    $("rdp-rows").innerHTML = rows.length
      ? rows.map((r) => `<tr>
          <td class="dim">${esc(fmtTime(r.time))}</td>
          <td><span class="chip ${r.kind === "logon" || r.kind === "reconnect" ? "c-warn" : ""}">${esc(r.kind)}</span></td>
          <td class="dim" style="overflow-wrap:anywhere">${esc(String(r.msg || "").slice(0, 220))}</td>
        </tr>`).join("")
      : `<tr><td colspan="3"><div class="empty">No remote desktop activity in the last 4 hours.</div></td></tr>`;
  }

  function renderBanners(d) {
    const out = [];
    if (!d.elevated) {
      out.push(`<div class="banner err"><span class="banner-k">Blind spot</span><span>
        Without admin rights this view can only show network connections — sign-in sessions,
        file shares and remote desktop history stay hidden.
        Launch from the <strong>Active Sessions</strong> desktop shortcut for the full list.
      </span></div>`);
    }
    if (d.fatal) out.push(`<div class="banner err"><span class="banner-k">Collector</span><span>${esc(d.fatal)}</span></div>`);
    $("banners").innerHTML = out.join("");
  }

  /* ---------- main loop ---------- */
  async function refresh() {
    let d;
    try {
      const resp = await fetch("/api/sessions", { cache: "no-store" });
      if (resp.status === 401 || resp.status === 403) {
        // The dashboard was restarted (a session lasts as long as its
        // process) or the page was opened without the shortcut. What is on
        // screen is no longer being updated, so say so plainly.
        document.body.dataset.threat = "clear";
        document.body.dataset.locked = "1";
        $("headline").textContent = "Locked";
        $("note").textContent = "Reopen this dashboard from the Active Sessions desktop shortcut.";
        $("foot-live").textContent = "locked";
        $("banners").innerHTML =
          `<div class="banner err"><span class="banner-k">Signed out</span><span>The dashboard was
           restarted, so this window is no longer signed in and what it shows is out of date.
           Reopen it from the Active Sessions desktop shortcut.</span></div>`;
        return;
      }
      d = await resp.json();
    } catch {
      $("foot-live").textContent = "reconnecting…";
      return;
    }
    latest = d;
    delete document.body.dataset.locked;

    const zt = d.counts.byScope.zerotier || 0;
    const inet = d.counts.byScope.internet || 0;
    const logons = d.counts.logons || 0;
    // Only traffic someone else initiated warrants a warning tint; sessions we
    // opened ourselves (an outbound SSH, say) are normal.
    const ztIn = (d.established || []).filter(
      (c) => c.scope === "zerotier" && c.direction === "inbound").length;

    document.body.dataset.threat = ztIn > 0 ? "warning" : "clear";
    $("headline").textContent = ztIn
      ? `${ztIn} ZeroTier peer${ztIn === 1 ? "" : "s"} connected in`
      : zt
        ? `${zt} outbound ZeroTier session${zt === 1 ? "" : "s"}, nothing reaching in`
        : `${d.counts.established} connections, none over ZeroTier`;
    $("note").textContent =
      `${logons} sign-in session${logons === 1 ? "" : "s"} · ${d.counts.listening} listening port${d.counts.listening === 1 ? "" : "s"} · ${d.counts.smb} share session${d.counts.smb === 1 ? "" : "s"}`;

    const set = (id, v, cls) => {
      const el = $(id);
      el.textContent = v;
      el.className = "readout-v " + (v ? cls : "is-zero");
    };
    set("n-zt", zt, "is-good");
    set("n-inet", inet, "is-warn");
    set("n-logon", logons, "is-good");

    $("c-logons").textContent = logons;
    $("mast-sub").textContent = d.consoleUser || "who is on this PC";
    $("foot-host").textContent =
      `${d.host || "?"} · ${d.elevated ? "elevated" : "limited"} · poll ${d.pollDurationMs ?? "?"}ms`;
    $("foot-user").textContent = d.currentUser ? `running as ${d.currentUser}` : "";
    $("foot-live").textContent = "live";

    renderBanners(d);
    renderLogons(d);
    renderProcs(d);
    renderConns(d);
    renderListen(d);
    renderShares(d);
    renderRdp(d);
  }

  $("conn-filter").addEventListener("input", (e) => {
    filter = e.target.value.trim();
    if (latest) renderConns(latest);
  });

  refresh();
  setInterval(refresh, 4000);
})();
