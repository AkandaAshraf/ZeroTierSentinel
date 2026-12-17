/* ZeroTier Sentinel — dashboard controller. */
(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const REDUCED = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  const esc = (s) =>
    String(s ?? "").replace(/[&<>"']/g, (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  const SEV_CHIP = { critical: "c-crit", warning: "c-warn", info: "c-info" };

  // Only findings that name a real remote party can be allowlisted. Exposure
  // and firewall notes describe this PC's own posture — there is nobody to trust.
  const TRUSTABLE = new Set(["zt-inbound", "inbound", "failed-logon", "remote-logon", "smb-session"]);
  // The chip shown where a Trust button would go. It has to track what the
  // finding actually says: "close the port" on a port the firewall already
  // blocks, or "at the keyboard" on a probe this PC aimed at itself, is the
  // dashboard contradicting its own detail line.
  const KIND_HINT = { exposure: "close the port", firewall: "turn it back on",
                      "failed-logon": "at the keyboard",
                      "inbound-rule": "run harden.ps1",
                      "other-vpn": "mark it expected below",
                      "vpn-server": "mark it expected below",
                      "vpn-config": "fix the config",
                      "vpn-unread": "check the config",
                      "remote-logon": "no source address",
                      "conn-flood": "find what is connecting",
                      "log-limit": "counts are low",
                      "audit-policy": "turn auditing on",
                      "port-proxy": "remove the forwarder",
                      "sentinel-blind": "run restart.ps1" };

  function sideHint(e) {
    const m = e.meta || {};
    if (e.kind === "failed-logon") {
      if (m.origin === "self") return "this PC itself";
      if (m.origin === "program") return "a program on this PC";
      if (m.origin === "browser") return "a browser's own check";
      if (m.origin === "unrecorded") return "source not recorded";
      if (m.origin === "aggregate") return "many sources";
      return "at the keyboard";
    }
    if (e.kind === "inbound-rule") {
      return m.scoped ? "scoped to one app" : "run harden.ps1";
    }
    if (e.kind === "firewall") {
      if (m.problem === "other-product") return m.state === "on" ? "check it there" : "switch it on";
      if (m.problem === "service-stopped") return "start the service";
      if (m.problem === "allows-by-default") return "block by default";
    }
    if (e.kind === "exposure") {
      if (m.reachable === "blocked") return "firewall blocks it";
      if (m.reachable === "open") return "close the port";
      return "unconfirmed";
    }
    return KIND_HINT[e.kind] || "review";
  }

  /* ---------- schematic rail ---------- */
  function drawSchematic(state) {
    const host = $("schematic-canvas");
    const nets = state.zt.networks || [];
    const conns = state.ztConnections || [];

    if (!nets.length) {
      host.innerHTML = `<div class="empty">No ZeroTier networks joined.</div>`;
      $("schematic-legend").textContent = "";
      return;
    }

    // Group inbound peers per network, so each wire shows who is on it.
    const byNet = new Map(nets.map((n) => [n.nwid, []]));
    for (const c of conns) {
      const list = byNet.get(c.ztNwid);
      if (list && !list.some((x) => x.remote === c.remote)) list.push(c);
    }

    const W = 1000;
    const rowH = 62;
    const H = 26 + (nets.length - 1) * rowH + 32;   // last row's port label + breathing room
    const hubX = W - 132;          // "you" sit on the right; traffic flows inward
    const railX0 = 186;            // clear of the network-id column

    let svg = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="ZeroTier perimeter schematic" preserveAspectRatio="xMidYMid meet">`;
    svg += `<defs>
      <linearGradient id="wire" x1="0" x2="1">
        <stop offset="0%" stop-color="#1F2F3B"/><stop offset="100%" stop-color="#1B7C74"/>
      </linearGradient>
      <linearGradient id="wire-hot" x1="0" x2="1">
        <stop offset="0%" stop-color="#1F2F3B"/><stop offset="100%" stop-color="#FF4B5C"/>
      </linearGradient>
    </defs>`;

    nets.forEach((n, i) => {
      const y = 26 + i * rowH;
      const peers = byNet.get(n.nwid) || [];
      const hot = peers.some((p) => p.direction === "inbound" && SENSITIVE.has(p.lport));
      const anyIn = peers.some((p) => p.direction === "inbound");
      const wire = anyIn ? (hot ? "url(#wire-hot)" : "url(#wire)") : "#1F2F3B";

      // network label
      svg += `<text x="0" y="${y + 4}" fill="#3FD3C6" font-family="Cascadia Mono, Consolas, monospace"
                font-size="12" font-weight="700" letter-spacing="1.2">${esc(n.nwid || "?")}</text>`;
      const nm = n.name || "";
      svg += `<text x="0" y="${y + 20}" fill="#4C6072" font-family="Segoe UI, sans-serif"
                font-size="10.5">${esc(nm.length > 22 ? nm.slice(0, 21) + "…" : nm)}</text>`;

      // the wire
      svg += `<line x1="${railX0}" y1="${y}" x2="${hubX}" y2="${y}" stroke="${wire}" stroke-width="1.5"/>`;

      if (!peers.length) {
        svg += `<text x="${railX0 + 12}" y="${y - 9}" fill="#4C6072"
                  font-family="Segoe UI, sans-serif" font-size="10.5">quiet — no inbound connections</text>`;
      }

      // peers as nodes on the wire, plus an inward pulse
      const span = hubX - railX0 - 40;
      peers.slice(0, 8).forEach((p, k) => {
        const px = railX0 + 26 + (peers.length === 1 ? span * 0.45 : (span * k) / Math.max(peers.length - 1, 1)) * 0.86;
        const isIn = p.direction === "inbound";
        const isHot = isIn && SENSITIVE.has(p.lport);
        // warm = reaching in, cool = we opened it
        const col = isHot ? "#FF4B5C" : isIn ? "#FFB020" : "#3FD3C6";
        svg += `<circle cx="${px}" cy="${y}" r="${isIn ? 5 : 3.5}" fill="${col}" opacity="${isIn ? 0.9 : 0.55}"/>`;
        if (isIn) {
          svg += `<circle cx="${px}" cy="${y}" r="5" fill="none" stroke="${col}" stroke-width="1" opacity="0.4">`;
          svg += REDUCED ? `` : `<animate attributeName="r" values="5;13;5" dur="2.4s" repeatCount="indefinite"/>
                                <animate attributeName="opacity" values="0.5;0;0.5" dur="2.4s" repeatCount="indefinite"/>`;
          svg += `</circle>`;
        }
        svg += `<text x="${px}" y="${y - 13}" fill="${col}" text-anchor="middle"
                  font-family="Cascadia Mono, Consolas, monospace" font-size="10"
                  opacity="${isIn ? 1 : 0.7}">${esc(p.remote)}</text>`;
        svg += `<text x="${px}" y="${y + 21}" fill="#7B93A6" text-anchor="middle"
                  font-family="Cascadia Mono, Consolas, monospace" font-size="9.5"
                  opacity="${isIn ? 1 : 0.6}">${isIn ? ":" + esc(p.lport) : "out :" + esc(p.rport)}</text>`;

        if (!REDUCED) {
          // travel direction encodes who initiated: inbound flows toward THIS PC
          const from = isIn ? px : hubX;
          const to = isIn ? hubX : px;
          svg += `<circle r="${isIn ? 3 : 2}" fill="${col}" opacity="${isIn ? 1 : 0.6}">
                    <animateMotion dur="${isIn ? 1.9 : 2.8}s" repeatCount="indefinite"
                      path="M ${from} ${y} L ${to} ${y}"/>
                    <animate attributeName="opacity" values="0;1;1;0" dur="${isIn ? 1.9 : 2.8}s" repeatCount="indefinite"/>
                  </circle>`;
        }
      });

      if (peers.length > 8) {
        svg += `<text x="${hubX - 30}" y="${y - 11}" fill="#7B93A6" text-anchor="end"
                  font-family="Segoe UI, sans-serif" font-size="10">+${peers.length - 8} more</text>`;
      }
    });

    // the hub — this PC
    const midY = 26 + ((nets.length - 1) * rowH) / 2;
    const inbound = conns.filter((c) => c.direction === "inbound");
    const anyHot = inbound.some((c) => SENSITIVE.has(c.lport));
    const hubCol = anyHot ? "#FF4B5C" : inbound.length ? "#FFB020" : "#3FD3C6";
    svg += `<line x1="${hubX}" y1="26" x2="${hubX}" y2="${26 + (nets.length - 1) * rowH}"
              stroke="#30485B" stroke-width="1"/>`;
    svg += `<rect x="${hubX + 14}" y="${midY - 17}" width="106" height="34" rx="3"
              fill="#16222C" stroke="${hubCol}" stroke-width="1.5"/>`;
    svg += `<text x="${hubX + 67}" y="${midY + 4}" fill="${hubCol}" text-anchor="middle"
              font-family="Cascadia Mono, Consolas, monospace" font-size="11.5"
              font-weight="700" letter-spacing="1.4">THIS PC</text>`;
    svg += `</svg>`;

    host.innerHTML = svg;
    $("schematic-legend").textContent = inbound.length
      ? `${inbound.length} reaching in · ${conns.length - inbound.length} outbound`
      : conns.length
        ? `nothing reaching in · ${conns.length} outbound`
        : "no traffic";
  }

  // Ports the backend treats as remote control or administration. The list
  // comes with every state reply (threat.py is the only place it is kept);
  // these are only what is shown before the first reply.
  let SENSITIVE = new Set([3389, 445, 139, 5985, 5986, 22, 5900, 1433, 3306, 5432, 6379, 27017]);

  // Addresses the firewall is already blocking. Kept at module scope so an
  // alert can show "blocked" instead of offering the button a second time.
  let blockedIps = new Set();

  /* ---------- alerts ---------- */
  /* ---------- the AI helper ---------- */
  // Questions asked on the page, by finding key, as the server last told us.
  let aiQuestions = new Map();
  let aiChoiceTouched = false;
  const AI_LABEL = { agy: "agy", claude: "Claude Code", codex: "Codex", gemini: "Gemini CLI",
                     ollama: "Ollama", custom: "a custom setup" };
  const aiLabel = (p) => AI_LABEL[p] || "the AI";
  const aiBusy = (q) => q && (q.state === "waiting" || q.state === "working");

  // The answer is untrusted text from a model: esc() keeps it text.
  function aiBlock(q) {
    if (!q) return "";
    if (q.state === "waiting") {
      return `<div class="alert-ai"><span class="chip c-info">AI</span> waiting for the AI helper…</div>`;
    }
    if (q.state === "working") {
      return `<div class="alert-ai"><span class="chip c-info">AI</span> thinking about this finding…</div>`;
    }
    if (q.state === "failed") {
      return `<div class="alert-ai is-failed"><span class="chip c-warn">AI</span> could not answer: ${esc(q.error)}</div>`;
    }
    return `<div class="alert-ai"><span class="chip c-info">AI · ${esc(q.provider)} · ${esc(fmtWhen(q.answered))}</span>
      <div class="alert-ai-text">${esc(q.text)}</div></div>`;
  }

  function askButton(e) {
    const q = aiQuestions.get(e.key);
    const label = aiBusy(q) ? "Asking…" : q ? "Ask again" : "Ask AI";
    return `<button class="btn" data-ask="${esc(e.key)}"${aiBusy(q) ? " disabled" : ""}
      title="Ask the AI what this means, with everything else on this page as context">${label}</button>`;
  }

  function renderAlerts(events) {
    const host = $("alerts");
    if (!events.length) {
      host.innerHTML = `<div class="card"><div class="empty">
        Nothing is reaching into this PC over ZeroTier. The sentinel keeps watching.
      </div></div>`;
      return;
    }
    host.innerHTML = events.map((e) => `
      <article class="alert sev-${esc(e.severity)}">
        <div class="alert-bar"></div>
        <div class="alert-main">
          <div class="alert-title">
            ${esc(e.title)}
            <span class="chip ${SEV_CHIP[e.severity] || ""}">${esc(e.severity)}</span>
            <span class="chip">${esc(e.kind)}</span>
          </div>
          <div class="alert-detail">${esc(e.detail)}</div>
          ${aiBlock(aiQuestions.get(e.key))}
        </div>
        <div class="alert-side">
          ${TRUSTABLE.has(e.kind) && e.source
            ? `<button class="btn" data-trust="${esc(e.source)}">Trust ${esc(e.source)}</button>
               ${blockedIps.has(e.source)
                 ? `<span class="chip c-good">blocked</span>`
                 : `<button class="btn danger" data-block="${esc(e.source)}"
                      data-reason="${esc(e.title)}">Block ${esc(e.source)}</button>`}`
            : `<span class="chip">${esc(sideHint(e))}</span>`}
          ${e.kind === "inbound-rule" && e.meta && e.meta.name
            ? `<button class="btn" data-fw-find="${esc(e.meta.name)}"
                 data-fw-label="${esc(e.meta.rule || "")}">Switch off this rule…</button>` : ""}
          ${e.key ? askButton(e) : ""}
        </div>
      </article>`).join("");

    host.querySelectorAll("[data-trust]").forEach((b) =>
      b.addEventListener("click", () => trust("ips", b.dataset.trust)));
    host.querySelectorAll("[data-block]").forEach((b) =>
      b.addEventListener("click", () => setBlock(b.dataset.block, "block", b.dataset.reason, b)));
    host.querySelectorAll("[data-ask]").forEach((b) =>
      b.addEventListener("click", () => askAI(b.dataset.ask, b)));
    host.querySelectorAll("[data-fw-find]").forEach((b) =>
      b.addEventListener("click", () => fwFind(b.dataset.fwFind, b.dataset.fwLabel)));
  }

  /* ---------- the firewall card ---------- */
  // The last reply from /api/firewall, and the rule whose "Switch off" was
  // clicked once and is waiting for the second click that confirms it.
  let fwData = null;
  let fwArmed = null;
  let fwSwitching = false;
  const FW_ARM_MS = 6000;
  // A second click this soon after the first is one double-click, not a
  // decision: it does not confirm.
  const FW_SETTLE_MS = 400;

  // What the card shows unless asked for everything: rules a finding points
  // at, and rules that let traffic in on public networks (where ZeroTier is)
  // without naming a program and that can be switched from here. Windows
  // features add dozens of copies of rules nobody can switch off here.
  const fwWorthALook = (r) => r.concerns.length ||
    (r.known && r.switchable && r.onPublic && !r.program && !r.owned);
  const fwIsArmed = (name) => fwArmed && fwArmed.name === name && Date.now() < fwArmed.until;

  // The full check: one line per question. "Show rules" lists that answer's
  // rules in the table below, until the search box or another answer is used.
  let fwOnly = null;
  let fwAgain = null;
  const FW_STATE = { ok: ["c-good", "fine"], note: ["c-info", "note"], warn: ["c-warn", "look"],
                     bad: ["c-crit", "problem"], unknown: ["", "not known"] };
  const FW_PORT = { open: "open", blocked: "blocked", unknown: "not certain" };

  function renderFwCheck(check) {
    const host = $("fw-check");
    if (!check) { host.innerHTML = ""; return; }
    const details = host.querySelector("details");
    const open = details && details.open;
    const chip = (s) => {
      const [cls, word] = FW_STATE[s] || FW_STATE.unknown;
      return `<span class="chip ${cls}">${word}</span>`;
    };
    const portClass = (l) => l.status === "blocked" ? "c-good"
      : l.status === "open" ? (l.sensitive && !l.limited ? "c-crit" : "c-warn") : "";
    host.innerHTML = `<div class="fw-verdict">${chip(check.state)} ${esc(check.headline)}</div>` +
      check.items.map((i) => `<div class="fw-item" data-fw-item="${esc(i.id)}">
        <span>${chip(i.state)}</span>
        <span>${esc(i.title)}${i.detail ? `<div class="fw-item-detail">${esc(i.detail)}</div>` : ""}</span>
        <span>${i.rules && i.rules.length ? `<button class="btn" data-fw-show="${esc(i.id)}">${
          fwOnly === i.id ? "Show all" : "Show rules"}</button>` : ""}</span>
      </div>`).join("") +
      (check.listeners.length ? `<details class="fw-ports"${open ? " open" : ""}>
        <summary>Ports programs listen on (${esc(check.listenersTotal)})</summary><ul>${
          check.listeners.map((l) => `<li><span class="chip ${portClass(l)}">${l.limited ? "limited" : FW_PORT[l.status] || "not certain"}</span>
            ${esc(l.port)}${l.service ? ` ${esc(l.service)}` : ""}${l.proc ? ` · ${esc(l.proc)}` : ""}
            <span class="faint">${esc(l.why)}</span></li>`).join("")}</ul></details>` : "");
    host.querySelectorAll("[data-fw-show]").forEach((b) => b.addEventListener("click", () => {
      fwOnly = fwOnly === b.dataset.fwShow ? null : b.dataset.fwShow;
      $("fw-search").value = "";
      renderFirewall();
      if (fwOnly) $("fw-rows").scrollIntoView({ behavior: REDUCED ? "auto" : "smooth", block: "nearest" });
    }));
  }

  function renderFirewall() {
    const d = fwData;
    if (!d) return;
    const only = fwOnly && d.check && d.check.items.find((i) => i.id === fwOnly);
    const names = only && only.rules && only.rules.length ? new Set(only.rules) : null;
    if (!names) fwOnly = null;      // its last rule was switched off: show the usual list again
    renderFwCheck(d.check);
    const status = $("fw-status");
    status.className = "fw-status" + (d.error ? " is-err" : "");
    status.textContent = d.error
      ? `Could not read the rules: ${d.error}${d.rules.length ? " (showing the last list read)" : ""}`
      : d.readAt ? `Read at ${new Date(d.readAt * 1000).toLocaleTimeString()}`
      : d.busy ? "Reading the rules…" : "";

    const q = $("fw-search").value.trim().toLowerCase();
    const every = $("fw-all").checked;
    const shown = d.rules.filter((r) => names ? names.has(r.name) : q
      ? [r.displayName, r.name, r.group, r.lets, r.programPath, r.from, r.profiles.join(" "), r.concerns.join(" ")]
          .join(" ").toLowerCase().includes(q)
      : every || fwWorthALook(r));
    $("fw-count").textContent = d.rules.length
      ? `${shown.length} of ${d.rules.length} rule${d.rules.length === 1 ? "" : "s"}` : "";

    const action = (r) => {
      if (!r.switchable) return `<span class="fw-fixed">${esc(r.fixed)}</span>`;
      const armed = fwIsArmed(r.name);
      return `<button class="btn danger" data-fw-off="${esc(r.name)}"${fwSwitching ? " disabled" : ""}
        aria-label="Switch off ${esc(r.displayName)}">${armed ? "Click again to switch off" : "Switch off"}</button>`;
    };
    $("fw-rows").innerHTML = shown.length ? shown.map((r) => `
      <tr>
        <td class="fw-name">${esc(r.displayName)}
          ${r.group ? `<span class="fw-group">${esc(r.group)}</span>` : ""}
          ${r.concerns.map((c) => `<span class="fw-why">⚠ ${esc(c)}</span>`).join("")}</td>
        <td>${esc(r.lets)}${r.open ? ` <span class="chip c-warn">to anything listening</span>` : ""}</td>
        <td title="${esc(r.programPath)}">${r.program ? esc(r.program)
          : r.owned ? `<span class="dim">one app only</span>` : `<span class="dim">any program</span>`}</td>
        <td>${esc(r.from)}</td>
        <td>${r.profiles.map((p) =>
          `<span class="chip ${/^(public|any)$/i.test(p) ? "c-zt" : ""}">${esc(p)}</span>`).join(" ")}</td>
        <td>${action(r)}</td>
      </tr>`).join("")
      : `<tr><td colspan="6" class="empty">${q ? "No rule matches that search."
          : d.rules.length ? `No rule lets traffic in on public networks without naming a program.
             Tick “show every rule” to see all ${d.rules.length}.`
          : d.error ? "" : "No inbound Allow rule is switched on."}</td></tr>`;

    $("fw-off").innerHTML = d.off.length
      ? `<div class="fw-off"><span class="eyebrow">Switched off here</span>${d.off.map((o) => o.canSwitchOn
          ? `<span class="chip">${esc(o.displayName)}
               <button class="btn chip-x" data-fw-on="${esc(o.name)}"${fwSwitching ? " disabled" : ""}
                 aria-label="Switch ${esc(o.displayName)} back on">switch on</button></span>`
          : `<span class="chip" title="${esc(o.note)}">${esc(o.displayName)}</span>
             <span class="fw-off-note">${esc(o.note)}</span>`).join("")}</div>`
      : "";

    $("fw-rows").querySelectorAll("[data-fw-off]").forEach((b) =>
      b.addEventListener("click", () => {
        const name = b.dataset.fwOff;
        if (fwIsArmed(name)) {
          if (Date.now() - fwArmed.at >= FW_SETTLE_MS) fwSwitch(name, "off", b);
          return;
        }
        fwArmed = { name, at: Date.now(), until: Date.now() + FW_ARM_MS };
        renderFirewall();
        setTimeout(renderFirewall, FW_ARM_MS + 100);
      }));
    $("fw-off").querySelectorAll("[data-fw-on]").forEach((b) =>
      b.addEventListener("click", () => fwSwitch(b.dataset.fwOn, "on", b)));
  }

  async function fwLoad(fresh) {
    try {
      const resp = await fetch("/api/firewall" + (fresh ? "?fresh=1" : ""), { cache: "no-store" });
      if (resp.status === 401 || resp.status === 403) { showLocked(); return; }
      fwData = await resp.json();
    } catch { return; }
    renderFirewall();
    // the rules are being read for someone else, or their programs are still
    // being looked at: ask again shortly
    clearTimeout(fwAgain);
    if ((fwData.busy && !fwData.readAt) || fwData.checking) fwAgain = setTimeout(() => fwLoad(false), 3000);
  }

  async function fwSwitch(name, action, btn) {
    if (fwSwitching) return;
    fwArmed = null;
    fwSwitching = true;
    if (btn) { btn.disabled = true; btn.textContent = action === "off" ? "Switching off…" : "…"; }
    try {
      const resp = await fetch("/api/firewall", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action, name }),
      });
      if (resp.status === 401) { showLocked(); return; }
      const res = await resp.json();
      if (res.ok && Array.isArray(res.rules)) {
        fwData = res;
        if (res.warning) flash("May not be in force", res.warning);
      }
      else { flash("Firewall", res.error || "the request was refused"); await fwLoad(false); }
    } catch {
      await fwLoad(false);
    } finally {
      fwSwitching = false;
      renderFirewall();
    }
  }

  // From a finding: show that rule in the card, ready for its confirming click.
  function fwFind(name, label) {
    fwOnly = null;
    // a long label reaches the page shortened ("…"); the rule's own name always matches
    $("fw-search").value = label && !label.endsWith("…") ? label : name;
    fwArmed = { name, at: Date.now(), until: Date.now() + FW_ARM_MS };
    renderFirewall();
    setTimeout(renderFirewall, FW_ARM_MS + 100);
    $("fw-card").scrollIntoView({ behavior: REDUCED ? "auto" : "smooth", block: "start" });
  }

  /* ---------- tables ---------- */
  // Which door a connection came through, for the rows that did not arrive
  // over ZeroTier. The product name is from the backend's fixed table.
  const VIA_LABEL = { vpn: "other VPN", lan: "local network" };

  function renderConns(zt, elsewhere) {
    const rows = zt.concat(elsewhere);
    const inbound = rows.filter((c) => c.direction === "inbound").length;
    $("conn-count").textContent = rows.length
      ? `${inbound} inbound · ${rows.length - inbound} outbound`
      : "";
    $("conn-rows").innerHTML = rows.length
      ? rows.map((c) => {
          const isIn = c.direction === "inbound";
          const svc = isIn && SENSITIVE.has(c.lport);
          return `<tr>
            <td><span class="ip ${svc ? "hot" : ""}">${esc(c.remote)}</span>
              <span class="chip ${isIn ? "c-warn" : ""}">${isIn ? "inbound" : "outbound"}</span>
              ${VIA_LABEL[c.via] ? `<span class="chip" title="Arrived over ${esc(c.product || VIA_LABEL[c.via])}, not ZeroTier">${esc(c.via === "vpn" && c.product ? c.product : VIA_LABEL[c.via])}</span>` : ""}
              ${c.unlistened ? `<span class="chip c-warn" title="Nothing is listening on this port now">no listener</span>` : ""}</td>
            <td>${isIn
              ? `<span class="addr-dim">${esc(c.local)}</span><span class="port">:${esc(c.lport)}</span>`
              : `<span class="addr-dim">their</span><span class="port">:${esc(c.rport)}</span>`}</td>
            <td>${svc ? `<span class="chip c-crit">sensitive</span>` : `<span class="faint">—</span>`}</td>
            <td class="dim">${esc(c.proc || "?")}</td>
          </tr>`;
        }).join("")
      : `<tr><td colspan="4"><div class="empty">No peer is connected to this PC right now.</div></td></tr>`;
  }

  function renderNets(nets) {
    $("net-count").textContent = nets.length ? `${nets.length} joined` : "";
    $("net-rows").innerHTML = nets.length
      ? nets.map((n) => {
          const ok = n.status === "OK";
          const risky = n.allowDefault;
          return `<tr>
            <td><span class="addr">${esc(n.nwid)}</span></td>
            <td class="dim">${esc(n.name)}
              ${risky ? `<span class="chip c-warn" title="This network can route all your internet traffic">default route</span>` : ""}</td>
            <td>${(n.ips || []).map((i) => `<span class="ip">${esc(i)}</span>`).join("<br>") || `<span class="faint">—</span>`}</td>
            <td><span class="chip ${ok ? "c-good" : "c-warn"}">${esc(n.status || n.adapterStatus || "?")}</span></td>
          </tr>`;
        }).join("")
      : `<tr><td colspan="4"><div class="empty">No networks joined.</div></td></tr>`;
  }

  function renderPeers(peers) {
    const real = peers.filter((p) => !p.controllerFor).length;
    $("peer-count").textContent = peers.length
      ? `${real} node${real === 1 ? "" : "s"} · ${peers.length - real} controller${peers.length - real === 1 ? "" : "s"}`
      : "";
    $("peer-rows").innerHTML = peers.length
      ? peers.slice(0, 60).map((p) => `<tr>
          <td><span class="addr" style="${p.controllerFor ? "opacity:.6" : ""}">${esc(p.address)}</span>
            ${p.controllerFor ? `<span class="chip" title="Runs network ${esc(p.controllerFor)}">controller</span>` : ""}</td>
          <td class="dim">${esc(p.pathAddress || "relayed")}</td>
          <td class="num dim">${p.latency >= 0 ? esc(p.latency) + " ms" : "—"}</td>
          <td><span class="chip ${p.pathActive && !p.controllerFor ? "c-good" : ""}">${p.pathActive ? "direct" : "relay"}</span></td>
        </tr>`).join("")
      : `<tr><td colspan="4"><div class="empty">No peers visible. ZeroTier API needs admin rights.</div></td></tr>`;
  }

  /* ---------- other VPNs ---------- */
  // Adapter, profile and service names are whatever the software that set the
  // VPN up chose to call them, so every field of a row goes through esc(),
  // the id included.
  // How long ago a moment given in seconds since 1970 was, in plain words.
  function agoSeconds(unix) {
    const s = Math.max(0, Math.round(Date.now() / 1000 - Number(unix)));
    if (!isFinite(s)) return "";
    if (s < 90) return `${s} s ago`;
    if (s < 5400) return `${Math.round(s / 60)} min ago`;
    if (s < 172800) return `${Math.round(s / 3600)} h ago`;
    return `${Math.round(s / 86400)} days ago`;
  }

  // What a tunnel's own settings say, for OpenVPN and WireGuard. Every value
  // comes from a config file or a tunnel someone else may have set up, so
  // each one goes through esc().
  const AUTH = { certificate: "clients need a certificate",
                 password: "clients need only a password",
                 "shared key": "the other end needs the shared key",
                 "control port": "the program on its control port decides who connects",
                 plugin: "a plugin decides who connects",
                 none: "nothing checks who connects" };
  const UNREAD = { unreadable: "could not be opened",
                   "too big": "too big to be a config, not read",
                   includes: "pulls in another file, not followed",
                   elsewhere: "runs from outside OpenVPN's folders" };
  function vpnDetails(v) {
    const d = v.details;
    if (!d || typeof d !== "object") return "";
    const lines = [];
    const join = (parts) => parts.filter(Boolean).join(" · ");
    if (d.kind === "wireguard") {
      const n = Number(d.peerCount) || 0;
      lines.push(join([
        d.listenPort ? `listens on <span class="port">UDP ${esc(d.listenPort)}</span>` : "",
        `${n} peer${n === 1 ? "" : "s"}${n ? " can connect in" : ""}`,
        d.autostart ? `<span class="chip c-info">starts with Windows</span>` : ""]));
      for (const p of (d.peers || []).slice(0, 8)) {
        lines.push(join([
          `peer <span class="ip">${esc(p.key)}…</span>`,
          p.endpoint ? `at <span class="ip">${esc(p.endpoint)}</span>` : `<span class="faint">no address yet</span>`,
          `may send from ${esc((p.allowedIps || []).join(", ") || "nothing")}`
            + (p.anyAddress ? ` <span class="chip c-warn" title="Whoever this peer passes on can reach this PC">any address</span>` : ""),
          p.lastHandshake ? `last heard ${esc(agoSeconds(p.lastHandshake))}` : `<span class="faint">never connected</span>`]));
      }
      if (n > 8) lines.push(`<span class="faint">and ${n - 8} more</span>`);
    } else if (d.kind === "openvpn-server") {
      const m = d.management;
      lines.push(join([
        `waits for clients on <span class="port">${esc(String(d.proto || "").toUpperCase())} ${esc(d.port)}</span>`
          + (d.bind ? ` on <span class="ip">${esc(d.bind)}</span>` : ""),
        esc(AUTH[d.clientAuth] || ""),
        d.strangersAnswered ? `<span class="chip c-warn" title="No tls-crypt or tls-auth key: anyone who reaches the port gets an answer">answers strangers</span>`
                            : "strangers get no answer",
        d.clientToClient ? "clients can reach each other" : "",
        d.autostart ? `<span class="chip c-info">starts with Windows</span>` : ""]));
      if (m && m.network) {
        lines.push(`<span class="chip c-crit">control port open to the network</span> <span class="ip">${esc(m.address)}</span>${m.port ? `:${esc(m.port)}` : ""}`);
      }
      lines.push(`<span class="faint">${esc(d.file)} · ${esc(FOLDER[d.folder] || d.folder)}</span>`);
    } else if (d.kind === "openvpn-unread") {
      lines.push(join([
        `<span class="chip c-warn" title="Whether it waits for others to connect in is not known">could not be checked</span>`,
        esc(UNREAD[d.reason] || UNREAD.unreadable),
        (d.listening || []).length
          ? `waits for packets on ${(d.listening || []).slice(0, 3).map((l) => `<span class="port">${esc(l)}</span>`).join(", ")}`
          : "",
        d.autostart ? `<span class="chip c-info">starts with Windows</span>` : ""]));
      if (d.management && d.management.network) {
        lines.push(`<span class="chip c-crit">control port open to the network</span> <span class="ip">${esc(d.management.address)}</span>${d.management.port ? `:${esc(d.management.port)}` : ""}`);
      }
      lines.push(`<span class="faint">${esc(d.file || "no config file")} · ${esc(FOLDER[d.folder] || d.folder)}</span>`);
    } else if (d.kind === "openvpn") {
      for (const c of (d.configs || []).slice(0, 8)) {
        lines.push(join([
          `<span class="vpn-config">${esc(c.name)}</span>`,
          (c.remotes || []).length ? `connects to ${(c.remotes || []).map((r) => `<span class="ip">${esc(r)}</span>`).join(", ")}`
                                   : (c.readable ? "" : `<span class="faint">could not be read</span>`),
          c.running ? `<span class="chip c-good">running</span>` : "",
          c.autostart ? `<span class="chip c-info">starts with Windows</span>` : "",
          c.management && c.management.network ? `<span class="chip c-crit">control port open to the network</span>` : "",
          `<span class="faint">${esc(FOLDER[c.folder] || c.folder)}</span>`]));
      }
      const more = (d.configs || []).length - 8;
      if (more > 0) lines.push(`<span class="faint">and ${more} more</span>`);
    }
    return lines.length
      ? `<tr class="vpn-detail"><td colspan="4">${lines.map((l) => `<div>${l}</div>`).join("")}</td></tr>`
      : "";
  }
  const FOLDER = { auto: "started by the OpenVPN service", system: "OpenVPN config folder",
                   user: "your OpenVPN folder", connect: "OpenVPN Connect",
                   process: "running" };

  function renderVpns(rows, al) {
    const connected = rows.filter((v) => v.status === "connected").length;
    $("vpn-count").textContent = rows.length
      ? `${connected} connected · ${rows.length - connected} idle`
      : "";
    $("vpn-rows").innerHTML = rows.length
      ? rows.map((v) => {
          const on = v.status === "connected";
          const server = v.role === "server";
          const unread = v.role === "unknown";
          return `<tr${v.details ? ` class="has-detail"` : ""}>
            <td><span class="vpn-product">${esc(v.product)}${server ? " server" : unread ? " config" : ""}</span>
              ${v.name && v.name !== v.product ? `<span class="vpn-name">${esc(v.name)}</span>` : ""}</td>
            <td><span class="chip ${on ? (v.expected ? "c-good" : "c-warn") : ""}">${on ? (server || unread ? "running" : "connected") : "idle"}</span>
              ${v.fullTunnel ? `<span class="chip c-warn" title="All of this PC's traffic goes through this VPN">full tunnel</span>` : ""}</td>
            <td>${(v.ips || []).map((i) => `<span class="ip">${esc(i)}</span>`).join("<br>") || `<span class="faint">—</span>`}</td>
            <td class="num"><button class="btn vpn-toggle ${v.expected ? "is-on" : ""}"
              data-vpn="${esc(v.id)}" data-vpn-action="${v.expected ? "remove" : "add"}"
              aria-pressed="${v.expected ? "true" : "false"}"
              title="${v.expected ? "Expected: it raises no alert. Click to be alerted about it again."
                                  : "Not expected: it raises an alert. Click if this VPN is meant to be here."}"
              >${v.expected ? "Expected" : "Not expected"}</button></td>
          </tr>${vpnDetails(v)}`;
        }).join("")
      : `<tr><td colspan="4"><div class="empty">No VPN detected. ZeroTier is the only overlay network on this PC.</div></td></tr>`;

    // A VPN marked as expected that is not here right now would otherwise be
    // invisible, with no way to take the mark back.
    const seen = new Set(rows.map((v) => v.id));
    const gone = (al.vpns || []).filter((id) => !seen.has(id));
    const stale = $("vpn-stale");
    stale.hidden = !gone.length;
    stale.innerHTML = gone.length
      ? `<div class="eyebrow">Expected, but not seen right now</div>
         <div class="row">${gone.map((id) =>
           `<span class="chip c-good">${esc(id)}
             <button class="btn chip-x" data-vpn="${esc(id)}" data-vpn-action="remove"
               aria-label="Stop expecting ${esc(id)}">✕</button>
           </span>`).join("")}</div>`
      : "";

    $("vpn-card").querySelectorAll("[data-vpn]").forEach((b) =>
      b.addEventListener("click", () => trust("vpns", b.dataset.vpn, b.dataset.vpnAction)));
  }

  function renderAllowlist(al) {
    const buckets = [["ips", "IP"], ["users", "Account"]];
    const parts = [];
    for (const [k, label] of buckets) {
      const items = al[k] || [];
      if (!items.length) continue;
      parts.push(`<div style="margin-bottom:8px">
        <div class="eyebrow" style="margin-bottom:5px">${label}</div>
        <div class="row">${items.map((v) =>
          `<span class="chip c-good">${esc(v)}
            <button class="btn" style="padding:0 4px;border:0;letter-spacing:0"
              data-untrust-bucket="${esc(k)}" data-untrust-value="${esc(v)}"
              aria-label="Stop trusting ${esc(v)}">✕</button>
          </span>`).join("")}</div>
      </div>`);
    }
    const host = $("allow-list");
    host.innerHTML = parts.join("") ||
      `<div class="empty" style="padding:12px">Nothing is allowlisted yet. Trust a source to stop it alerting.</div>`;
    // Two attributes, not one joined string: an account name may contain any
    // character, including whatever a separator would have been.
    host.querySelectorAll("[data-untrust-value]").forEach((b) =>
      b.addEventListener("click", () =>
        trust(b.dataset.untrustBucket, b.dataset.untrustValue, "remove")));
  }

  function renderBlocked(rows) {
    blockedIps = new Set(rows.map((r) => String(r.ip || "").trim()).filter(Boolean));
    $("block-count").textContent = rows.length ? `${rows.length} blocked` : "";
    const host = $("block-list");
    host.innerHTML = rows.length
      ? `<div class="row">${rows.map((r) =>
          `<span class="chip ${r.enabled ? "c-crit" : ""}">${esc(r.ip)}
            <button class="btn" style="padding:0 4px;border:0;letter-spacing:0"
              data-unblock="${esc(r.ip)}" aria-label="Unblock ${esc(r.ip)}">✕</button>
          </span>`).join("")}</div>`
      : `<div class="empty" style="padding:12px">Nothing is blocked. Use Block on an alert to
         stop an address reaching this PC.</div>`;
    host.querySelectorAll("[data-unblock]").forEach((b) =>
      b.addEventListener("click", () => setBlock(b.dataset.unblock, "unblock", "", b)));
  }

  let flashes = [];
  function renderBanners(state) {
    const out = [];
    if (!state.elevated) {
      out.push(`<div class="banner err"><span class="banner-k">Blind spot</span><span>
        Running without admin rights, so the ZeroTier API, sign-in history and file-share sessions
        are all unreadable — the sentinel can only see raw connections.
        Close this and launch from the <strong>ZeroTier Sentinel</strong> desktop shortcut to get the full picture.
      </span></div>`);
    }
    const age = Number.isFinite(state.findingsAgeSeconds)
      ? (state.findingsAgeSeconds < 120 ? `${state.findingsAgeSeconds} seconds`
                                        : `${Math.round(state.findingsAgeSeconds / 60)} minutes`)
      : null;
    if (state.blind) {
      out.push(`<div class="banner err"><span class="banner-k">Blind</span><span>
        The last ${esc(state.failedPasses)} collector passes failed
        (${esc(state.staleReason || state.fatal || "unknown")}), so <strong>nothing new is being
        detected</strong>${age ? ` and the findings below are ${esc(age)} old` : ""}.
        Run <strong>restart.ps1</strong> if this does not clear by itself.
      </span></div>`);
    } else if (state.stale) {
      out.push(`<div class="banner"><span class="banner-k">Stale</span><span>
        Showing the last good reading${age ? `, ${esc(age)} old` : ""} — the most recent pass
        did not complete (${esc(state.staleReason || "unknown")}). The next pass may recover on
        its own; if this persists, run <strong>restart.ps1</strong>.
      </span></div>`);
    }
    if ((state.errors || {}).notifications) {
      out.push(`<div class="banner err"><span class="banner-k">Notifications</span><span>
        ${esc(state.errors.notifications)}. Use <strong>Test alert</strong> below to check.
      </span></div>`);
    }
    if (state.fatal) {
      out.push(`<div class="banner err"><span class="banner-k">Collector</span><span>${esc(state.fatal)}</span></div>`);
    }
    const errs = Object.entries(state.errors || {}).filter(([k]) => k !== "notifications");
    if (errs.length && state.elevated) {
      out.push(`<div class="banner"><span class="banner-k">Partial</span><span>
        Some probes failed: ${errs.map(([k, v]) => `<strong>${esc(k)}</strong> (${esc(String(v).slice(0, 220))})`).join(", ")}
      </span></div>`);
    }
    flashes = flashes.filter((f) => f.until > Date.now());
    $("banners").innerHTML = flashes.map((f) => f.html).join("") + out.join("");
  }

  // The AI helper is optional and runs as a separate process. Its notes are
  // untrusted text: they go in with textContent, never as markup.
  function renderAdvice(advice, adv) {
    adv = adv || {};
    const status = $("ai-status");
    let text, cls = "", help = "";
    if (!adv.running) {
      text = "AI helper: not running";
      cls = "c-warn";
      help = adv.everSeen
        ? "The AI helper has stopped checking in. It starts again when you sign in to Windows."
        : "The AI helper is a separate task that runs without admin rights. Turn it on by " +
          "running setup.ps1 -Advisor once; then choose an AI here.";
    } else if (adv.wanted) {
      text = `AI helper: switching to ${aiLabel(adv.wanted)}…`;
    } else if (!adv.enabled) {
      text = "AI helper: off";
      help = "Choose an AI and press Use this AI. Nothing is sent until you do.";
    } else if (adv.error) {
      text = `AI helper: ${adv.provider || aiLabel(adv.preset)} has a problem`;
      cls = "c-warn";
      help = adv.error;
    } else {
      text = `AI helper: ${adv.provider || aiLabel(adv.preset)}`;
      cls = "c-good";
    }
    status.textContent = text;
    status.className = "chip " + cls;
    $("ai-help").textContent = help;

    const choice = $("ai-choice");
    const current = adv.wanted || adv.preset;
    // A setup made by hand is shown as such, not as the first preset in the list.
    let own = choice.querySelector('option[value="custom"]');
    if (current === "custom" && !own) {
      own = new Option("your own setup (advisor.json)", "custom");
      choice.add(own, 0);
    }
    if (!aiChoiceTouched && document.activeElement !== choice && AI_LABEL[current]) {
      choice.value = current;
    }
    const review = $("ai-review");
    const summary = aiQuestions.get("summary");
    review.disabled = aiBusy(summary);
    review.textContent = aiBusy(summary) ? "Reviewing…" : "Review everything now";
    if (summary && summary.state === "failed" && !aiBusy(summary)) {
      $("ai-help").textContent = `The review could not be done: ${summary.error}`;
    }

    $("advice-text").textContent = advice && advice.text ? advice.text : "";
    $("advice-meta").textContent = advice && advice.text
      ? `${advice.provider || "advisor"} · ${fmtWhen(advice.ts)}` : "";
  }

  function fmtWhen(iso) {
    const d = new Date(iso);
    return isNaN(d) ? "" : d.toLocaleString();
  }

  // Shown once the server stops accepting this browser's session: the
  // dashboard was restarted (a session lasts as long as its process), or the
  // page was opened without the shortcut. What is on screen is no longer
  // being updated, so say so where it cannot be missed. The page keeps
  // asking; reopening from the shortcut signs this window back in as well.
  let locked = false;
  function showLocked() {
    locked = true;
    document.body.dataset.threat = "clear";
    document.body.dataset.locked = "1";
    $("headline").textContent = "Locked";
    $("note").textContent = "Reopen this dashboard from the ZeroTier Sentinel desktop shortcut.";
    $("foot-live").textContent = "locked";
    $("banners").innerHTML =
      `<div class="banner err"><span class="banner-k">Signed out</span><span>The dashboard was
       restarted, so this window is no longer signed in and what it shows is out of date.
       Reopen it from the ZeroTier Sentinel desktop shortcut.</span></div>`;
  }

  // Kept for a while: the banners are drawn again every few seconds.
  function flash(kind, message) {
    const html = `<div class="banner err"><span class="banner-k">${esc(kind)}</span><span>${esc(message)}</span></div>`;
    flashes.unshift({ html, until: Date.now() + 20000 });
    $("banners").insertAdjacentHTML("afterbegin", html);
  }

  /* ---------- actions ---------- */
  async function askAI(key, btn) {
    if (btn) { btn.disabled = true; btn.textContent = "Asking…"; }
    try {
      const resp = await fetch("/api/ask", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ key }),
      });
      if (resp.status === 401) { showLocked(); return; }
      const res = await resp.json();
      if (!res.ok) flash("Not asked", res.error || "the request was refused");
    } catch { /* the next refresh shows the real state */ }
    await refresh();
  }

  async function chooseAI(preset, btn) {
    if (btn) btn.disabled = true;
    try {
      const resp = await fetch("/api/advisor/choose", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ preset }),
      });
      if (resp.status === 401) { showLocked(); return; }
      const res = await resp.json();
      if (!res.ok) flash("Not changed", res.error || "the request was refused");
      aiChoiceTouched = false;
    } catch { /* the next refresh shows the real state */ }
    finally { if (btn) btn.disabled = false; }
    await refresh();
  }

  async function trust(bucket, value, action = "add") {
    try {
      const resp = await fetch("/api/allowlist", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action, bucket, value }),
      });
      if (resp.status === 401) { showLocked(); return; }
      const res = await resp.json();
      await refresh();
      if (!res.ok) flash("Not trusted", res.error || "the request was refused");
    } catch { /* next poll will resync */ }
  }

  // Blocking is only ever an explicit click: the sentinel never adds a rule on
  // its own, so a false positive cannot cut off a peer this PC depends on.
  async function setBlock(ip, action, reason, btn) {
    const label = btn && btn.textContent;
    if (btn) { btn.disabled = true; btn.textContent = action === "block" ? "Blocking…" : "…"; }
    try {
      const resp = await fetch("/api/block", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action, ip, reason }),
      });
      if (resp.status === 401) { showLocked(); return; }
      const res = await resp.json();
      await refresh();
      if (!res.ok) flash("Block failed", res.error || "the request was refused");
      else if (res.warning) flash("May not be in force", res.warning);
    } catch {
      refresh();
    } finally {
      if (btn) { btn.disabled = false; if (label) btn.textContent = label; }
    }
  }

  /* ---------- main loop ---------- */
  async function refresh() {
    let state;
    try {
      const resp = await fetch("/api/state", { cache: "no-store" });
      if (resp.status === 401 || resp.status === 403) { showLocked(); return; }
      state = await resp.json();
    } catch {
      $("foot-live").textContent = "reconnecting…";
      return;
    }

    if (locked) { locked = false; delete document.body.dataset.locked; }
    document.body.dataset.threat = state.threatLevel;
    $("headline").textContent = state.headline;
    $("lamp").title = state.threatLevel;

    const c = state.counts;
    const note = state.threatLevel === "clear"
      ? `Watching ${state.zt.networks.length} network${state.zt.networks.length === 1 ? "" : "s"} · ${state.zt.peerCount} peers reachable`
      : `${c.critical} critical · ${c.warning} warning · ${c.info} note${c.info === 1 ? "" : "s"}`;
    $("note").textContent = note;

    const set = (id, v, cls) => {
      const el = $(id);
      el.textContent = v;
      el.className = "readout-v " + (v ? cls : "is-zero");
    };
    set("n-crit", c.critical, "is-crit");
    set("n-warn", c.warning, "is-warn");
    set("n-peers", state.zt.peerCount, "is-good");

    $("mast-sub").textContent = state.zt.address ? `node ${state.zt.address}` : "ZeroTier perimeter";
    $("foot-host").textContent =
      `${state.host || "?"} · ${state.elevated ? "elevated" : "limited"} · poll ${state.pollDurationMs ?? "?"}ms · ${new Date(state.ts || Date.now()).toLocaleTimeString()}`;
    $("foot-live").textContent = "live";

    renderBanners(state);
    aiQuestions = new Map((state.questions || []).map((q) => [q.key, q]));
    renderAlerts(state.events);
    drawSchematic(state);
    if (Array.isArray(state.sensitivePorts)) SENSITIVE = new Set(state.sensitivePorts);
    renderConns(state.ztConnections || [], state.inboundElsewhere || []);
    renderNets(state.zt.networks);
    renderPeers(state.zt.peers);
    renderVpns(state.vpns || [], state.allowlist || {});
    renderAllowlist(state.allowlist);
    renderBlocked(state.blocked || []);
    renderAdvice(state.advice, state.advisor);

    // Retitle the tab so a minimised window still signals trouble.
    const crit = c.critical;
    document.title = crit ? `(${crit}) ⚠ ZeroTier Sentinel` : "ZeroTier Sentinel";
  }

  $("ai-choice").addEventListener("change", () => { aiChoiceTouched = true; });
  $("ai-use").addEventListener("click", (e) => {
    if ($("ai-choice").value === "custom") return;      // already in use; nothing to switch to
    chooseAI($("ai-choice").value, e.currentTarget);
  });
  $("ai-review").addEventListener("click", (e) => askAI("summary", e.currentTarget));

  $("btn-toast").addEventListener("click", async (e) => {
    e.target.textContent = "Sending…";
    try { await fetch("/api/test-toast", { method: "POST" }); } catch { /* the button resets either way */ }
    setTimeout(() => (e.target.textContent = "Test alert"), 1200);
  });

  $("btn-ack").addEventListener("click", async (e) => {
    e.target.textContent = "Re-armed";
    try { await fetch("/api/acknowledge", { method: "POST" }); } catch { /* the next refresh shows the real state */ }
    setTimeout(() => (e.target.textContent = "Re-arm alerts"), 1400);
  });

  $("allow-add").addEventListener("click", () => {
    const v = $("allow-value").value.trim();
    if (!v) return;
    trust($("allow-bucket").value, v);
    $("allow-value").value = "";
  });
  $("allow-value").addEventListener("keydown", (e) => {
    if (e.key === "Enter") $("allow-add").click();
  });

  $("block-add").addEventListener("click", () => {
    const v = $("block-value").value.trim();
    if (!v) return;
    setBlock(v, "block", "blocked by hand from the dashboard", $("block-add"));
    $("block-value").value = "";
  });
  $("block-value").addEventListener("keydown", (e) => {
    if (e.key === "Enter") $("block-add").click();
  });

  $("fw-search").addEventListener("input", () => { fwOnly = null; renderFirewall(); });
  $("fw-all").addEventListener("change", () => { fwOnly = null; renderFirewall(); });
  $("fw-reload").addEventListener("click", () => fwLoad(true));

  refresh();
  setInterval(refresh, 4000);
  fwLoad(false);
  setInterval(() => fwLoad(false), 60000);
})();
