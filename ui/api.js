/* Kyoudai live wiring for the Tinsel UI.
   Plain JS, no dependencies. When harnessd answers /healthz, this replaces
   the fixture thread/HUD chrome with live state: Start task runs the REAL
   Tagflow pilot (model pill, composer goal), steps stream into the thread,
   the HUD tracks the task, and the diff gate gets a working Apply.
   Set window.KYOUDAI_LIVE = false before this script loads to disable. */
(function () {
  "use strict";

  if (typeof window.KYOUDAI_LIVE === "undefined") {
    window.KYOUDAI_LIVE = window.location.protocol === "http:" ||
      window.location.protocol === "https:";
  }
  if (!window.KYOUDAI_LIVE) return;

  var WORKSPACE = ".";
  try { WORKSPACE = localStorage.getItem("kyoudai-workspace") || WORKSPACE; } catch (e) {}
  var live = false;
  var lastTaskId = null;

  function onReady(fn) {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", fn);
    } else {
      fn();
    }
  }

  function apiToken() {
    try { return localStorage.getItem("kyoudai-token") || ""; } catch (e) { return ""; }
  }
  function withAuth(opts) {
    var o = Object.assign({}, opts || {});
    var tok = apiToken();
    if (tok) {
      o.headers = Object.assign({}, o.headers || {}, { "X-Kyoudai-Token": tok });
    }
    return o;
  }
  function fetchJSON(url, opts) {
    return fetch(url, withAuth(opts)).then(function (res) {
      if (res.ok) return res.json();
      return res.json().catch(function () { return {}; }).then(function (j) {
        var serverMsg = (j && j.error && j.error.message) || "";
        if (res.status === 401) {
          // Self-heal stale tabs: a tab opened before token
          // auto-injection (or with a rotated token) 401s forever.
          // Reload once per session — the served page re-injects the
          // current token into localStorage before any script runs.
          var lastHeal = 0;
          try { lastHeal = parseInt(localStorage.getItem("kyoudai-token-healed-at") || "0", 10) || 0; } catch (e) {}
          if (Date.now() - lastHeal > 60000) {
            try { localStorage.setItem("kyoudai-token-healed-at", String(Date.now())); } catch (e) {}
            setTimeout(function(){ location.reload(); }, 300);
          }
        }
        var hint = res.status === 401
          ? " (API token missing/wrong — reloading to auto-fix…; or paste the value from data/api.token into Settings)"
          : "";
        throw new Error(url + " -> " + res.status + (serverMsg ? ": " + serverMsg : hint));
      });
    });
  }

  /* Refined display: collapse markdown tables/fences/headers to plain prose,
     cap length, humanise tool names. Raw data stays in the ledger; the thread
     is for reading. */
  function cleanInline(s, max) {
    var t = String(s == null ? "" : s);
    t = t.replace(/```[\s\S]*?```/g, " ");
    t = t.split("\n").filter(function (line) {
      var lt = line.trim();
      if (lt.startsWith("|") && /^[\s|:.-]+$/.test(lt)) return false;
      return true;
    }).map(function (line) {
      var lt = line.trim();
      if (lt.startsWith("|")) {
        return lt.replace(/^\||\|$/g, "").split("|").map(function (c) { return c.trim(); }).filter(Boolean).join(", ");
      }
      return lt.replace(/^#{1,6}\s*/, "");
    }).join(" ");
    t = t.replace(/\*\*/g, "").replace(/__/g, "").replace(/\s+/g, " ").trim();
    if (max && t.length > max) t = t.slice(0, max - 1) + "…";
    return t;
  }
  function humanTool(tool) {
    var map = {
      read: "Read", edit: "Edited", write: "Wrote", bash: "Ran",
      browser_search: "Searched the web", browser_open: "Opened page",
      browser_read: "Read page", final: "Done",
      judge: "Judge", supervisor: "Supervisor",
      repo_map: "Repo map", code_search: "Code search", context_pack: "Context pack",
      symbol_search: "Symbols", repro_first: "Repro", format_fix: "Formatted",
      desktop_observe: "Desktop", desktop_act: "Desktop", call_graph: "Call graph"
    };
    if (map[tool]) return map[tool];
    return "Working";
  }

  var lastLineText = "";
  function appendThreadLine(text) {
    var inner = document.querySelector(".thread-inner");
    if (!inner) return;
    var cleaned = cleanInline(text, 240);
    if (!cleaned || cleaned === lastLineText) return;
    lastLineText = cleaned;
    var turn = document.createElement("div");
    turn.className = "turn";
    var p = document.createElement("p");
    p.className = "mono";
    p.style.fontSize = "12px";
    p.style.color = "var(--ink2)";
    p.textContent = cleaned;
    turn.appendChild(p);
    inner.appendChild(turn);
    var thread = document.getElementById("thread");
    if (thread) thread.scrollTop = thread.scrollHeight;
  }

  function appendThreadTurn(build) {
    var inner = document.querySelector(".thread-inner");
    if (!inner) return null;
    var turn = document.createElement("div");
    turn.className = "turn";
    build(turn);
    inner.appendChild(turn);
    var thread = document.getElementById("thread");
    if (thread) thread.scrollTop = thread.scrollHeight;
    return turn;
  }

  /* -- HUD ------------------------------------------------------------------ */
  var hudTimer = null;
  function hudEls() {
    var hud = document.getElementById("hud");
    if (!hud) return null;
    return {
      hud: hud,
      tid: hud.querySelector(".tid"),
      title: hud.querySelector(".ttitle"),
      pill: hud.querySelector(".pill"),
      elapsed: document.getElementById("hud-elapsed")
    };
  }
  var taskStarted = false;
  function hudShow(taskId, goal, title) {
    var els = hudEls();
    if (!els) return;
    taskStarted = true;
    els.hud.hidden = false;
    var chip = document.getElementById("hud-chip");
    if (chip) chip.textContent = (title || taskId) + " · RUNNING";
    var hudBody = els.hud.querySelector(".hud-body");
    if (hudBody && !hudBody.dataset.live) {
      hudBody.dataset.live = "1";
      hudBody.innerHTML = "";
      var line = document.createElement("div");
      line.id = "hud-live-status";
      line.className = "mono";
      line.style.cssText = "font-size:11px;line-height:1.6;color:var(--ink2)";
      line.textContent = "Live task — steps stream in the thread.";
      hudBody.appendChild(line);
    }
    var liveLine = document.getElementById("hud-live-status");
    if (liveLine) liveLine.textContent = "Live task — steps stream in the thread.";
    var hudBadge = document.querySelector("#nav-hud .badge");
    if (hudBadge) hudBadge.textContent = "1";
    var wrap = document.querySelector(".session-wrap");
    if (wrap) wrap.classList.add("hud-open");
    if (els.tid) {
      els.tid.textContent = taskId;
      // Human title is the name now; the numeric id hides behind it
      // (still available on hover via title attr).
      els.tid.style.display = title ? "none" : "";
      els.tid.title = taskId;
    }
    if (els.title) els.title.textContent = title || (goal || "").slice(0, 48);
    if (els.pill) { els.pill.textContent = "RUNNING"; els.pill.className = "pill running"; }
    var t0 = Date.now();
    function tick() {
      var s = Math.floor((Date.now() - t0) / 1000);
      var mm = String(Math.floor(s / 60)).padStart(2, "0");
      var ss = String(s % 60).padStart(2, "0");
      if (els.elapsed) els.elapsed.textContent = mm + ":" + ss;
    }
    tick();
    if (hudTimer) window.clearInterval(hudTimer);
    hudTimer = window.setInterval(tick, 1000);
  }
  function hudStatus(text, cls) {
    var els = hudEls();
    if (els && els.pill) { els.pill.textContent = text; els.pill.className = "pill " + cls; }
    var chip = document.getElementById("hud-chip");
    var tidEl = els && els.tid ? els.tid.textContent : "";
    if (chip && tidEl && tidEl !== "—") chip.textContent = tidEl + " · " + text;
    var line = document.getElementById("hud-live-status");
    if (line) line.textContent = "Status: " + text.toLowerCase() + " — steps stream in the thread.";
  }
  function hudStop() {
    if (hudTimer) { window.clearInterval(hudTimer); hudTimer = null; }
  }

  /* -- go live: fixture thread/HUD chrome steps aside ----------------------- */
  function goLive() {
    if (live) return;
    live = true;
    document.querySelectorAll(".mock-tag").forEach(function (el) { el.remove(); });
    var quota = document.querySelector(".tb-quota");
    if (quota) quota.remove();
    var inner = document.querySelector(".thread-inner");
    if (inner) {
      inner.innerHTML = "";
      var turn = document.createElement("div");
      turn.className = "turn";
      var p = document.createElement("p");
      p.className = "mono";
      p.style.fontSize = "12px";
      p.style.color = "var(--ink2)";
      p.textContent = "Connected. Describe a task and press Enter.";
      turn.appendChild(p);
      inner.appendChild(turn);
    }
    var sb = document.querySelector(".statusbar");
    if (sb) sb.innerHTML = "<span>harnessd 127.0.0.1:17841</span><span>ledger <b>hash-chained</b></span><span>model <b id=\"sb-model\">" + (selectedModel() || "tagflow-code-flash-1") + "</b></span><span>ws <input id=\"sb-ws\" type=\"text\" value=\"" + WORKSPACE.replace(/"/g, "") + "\" aria-label=\"Workspace directory\" style=\"width:150px;background:transparent;border:0;border-bottom:1px dotted var(--bord);color:var(--ink2);font:inherit;padding:0\" spellcheck=\"false\"></span><span style=\"margin-left:auto\">browser <b>127.0.0.1:7613</b></span><span>verified <b id=\"sb-verified\">live</b></span>";
    var wsInput = document.getElementById("sb-ws");
    if (wsInput) wsInput.addEventListener("change", function () {
      var v = wsInput.value.trim();
      if (!v) return;
      WORKSPACE = v;
      try { localStorage.setItem("kyoudai-workspace", v); } catch (e) {}
      appendThreadLine("Workspace set to " + v + " for new tasks.");
    });
    var hudBadge = document.querySelector("#nav-hud .badge");
    if (hudBadge) hudBadge.textContent = "0";
    var saWrap = document.getElementById("sa-wrap");
    if (saWrap) saWrap.hidden = true;
    var hud = document.getElementById("hud");
    if (hud) hud.hidden = true;
    var hudBody = document.querySelector("#hud .hud-body");
    if (hudBody && !hudBody.dataset.live) {
      hudBody.dataset.live = "1";
      hudBody.innerHTML = '<div id="hud-live-status" class="mono" style="font-size:11px;line-height:1.6;color:var(--ink2)">No live task yet.</div>';
    }
    var diffBadge = document.querySelector("[data-view='diffgate'] .badge");
    if (diffBadge) diffBadge.textContent = "0";
    var _tid = document.querySelector("#hud .tid");
    if (_tid) _tid.textContent = "—";
    var _tt = document.querySelector("#hud .ttitle");
    if (_tt) _tt.textContent = "No live task";
    var _pill = document.querySelector("#hud .pill");
    if (_pill) { _pill.textContent = "IDLE"; _pill.className = "pill"; }
    var _el = document.getElementById("hud-elapsed");
    if (_el) _el.textContent = "00:00";
    var _chip = document.getElementById("hud-chip");
    if (_chip) { _chip.hidden = true; _chip.textContent = "No live task"; }
    document.querySelectorAll("#view-settings .cap-row, #view-settings .kv").forEach(function (row) {
      if (/KEY FOUND|BALANCE|QUOTA LOW|Revoke/.test(row.textContent || "")) row.style.display = "none";
    });
    document.querySelectorAll("#view-skills *, #view-settings *").forEach(function (el) {
      if (el.children.length <= 2 && /193 local skills|showing 4 of 193|KEY FOUND|BALANCE|QUOTA LOW/.test(el.textContent || "")) {
        el.style.display = "none";
      }
    });
    loadLiveLedger();
    loadLiveSkills();
    loadLiveBenchmarks();
    loadDoctorView();
    loadLiveDiffGate();
    ["live-ledger", "live-skills", "live-benchmarks"].forEach(function (id) {
      hideOthers(document.getElementById(id));
    });
    var recheck = document.getElementById("doc-recheck");
    if (recheck) recheck.addEventListener("click", function () { loadDoctorView(); loadDoctor(); });
    loadDoctor();
  }

  function checkHealth() {
    var label = document.getElementById("health-label");
    fetchJSON("/healthz").then(function () {
      goLive();
    }).catch(function () {
      if (label) label.textContent = "Doctor offline";
    });
  }

  /* -- doctor: degraded count + badge + aria -------------------------------- */
  function loadDoctor() {
    var label = document.getElementById("health-label");
    var dot = document.querySelector(".healthdot[data-goto='doctor']");
    fetchJSON("/api/doctor").then(function (data) {
      var providers = (data && data.providers) || [];
      var n = providers.filter(function (p) {
        return p && p.reachable === false && !p.catalog_only;
      }).length;
      if (label) label.textContent = n + " degraded";
      if (dot) dot.setAttribute("aria-label", "Doctor — " + n + " degraded");
      var badge = document.querySelector("[data-view='doctor'] .badge");
      if (badge) badge.textContent = String(n);
      var sideDoc = document.querySelector("[data-view='doctor']");
      if (sideDoc) sideDoc.setAttribute("aria-label", "Doctor, " + n + " degraded");
      var hdDot = document.querySelector(".healthdot .hd-dot");
      if (hdDot) hdDot.classList.toggle("deg", n > 0);
    }).catch(function () { /* label keeps last honest value */ });
  }

  /* -- ledger: live section --------------------------------------------------- */
  function ensureLiveLedger() {
    var existing = document.getElementById("live-ledger");
    if (existing) return existing;
    var view = document.getElementById("view-ledger");
    if (!view) return null;
    var mount = view.querySelector(".view-body") ||
      view.querySelector(".ledger-list") || view;
    var box = document.createElement("div");
    box.id = "live-ledger";
    box.className = "mono";
    box.style.cssText = "font-size:11px;line-height:1.6;color:var(--ink2);" +
      "border:1px solid var(--hair);border-radius:6px;padding:8px 10px;" +
      "margin:0 0 12px;white-space:pre-wrap;word-break:break-word";
    var heading = document.createElement("div");
    heading.style.cssText = "font-size:11px;font-weight:500;" +
      "color:var(--mut);margin-bottom:6px";
    heading.textContent = "Live ledger (harnessd)";
    box.appendChild(heading);
    mount.insertBefore(box, mount.firstChild);
    return box;
  }

  function ledgerLine(e) {
    var parts = [];
    if (e.seq != null) parts.push("#" + e.seq);
    if (e.kind) parts.push(e.kind);
    if (e.actor) parts.push(e.actor);
    if (e.summary) parts.push(e.summary);
    if (!parts.length && e.task_id) parts.push(e.task_id);
    return parts.join(" ");
  }

  function loadLiveLedger() {
    var box = ensureLiveLedger();
    if (!box) return;
    fetchJSON("/api/ledger?limit=30").then(function (data) {
      var entries = Array.isArray(data) ? data : ((data && data.entries) || []);
      while (box.children.length > 1) box.removeChild(box.lastChild);
      if (!entries.length) {
        var empty = document.createElement("div");
        empty.textContent = "(no entries yet)";
        box.appendChild(empty);
        return;
      }
      entries.forEach(function (e) {
        var line = document.createElement("div");
        line.textContent = ledgerLine(e);
        box.appendChild(line);
      });
    }).catch(function () {
      while (box.children.length > 1) box.removeChild(box.lastChild);
      var line = document.createElement("div");
      line.textContent = "unreachable — no live data";
      box.appendChild(line);
    });
  }

  /* -- skills: live list ------------------------------------------------------ */
  function loadLiveSkills() {
    var view = document.getElementById("view-skills");
    if (!view) return;
    var mount = view.querySelector(".view-body") ||
      view.querySelector(".view-inner") || view;
    var box = document.getElementById("live-skills");
    if (!box) {
      box = document.createElement("div");
      box.id = "live-skills";
      box.className = "mono";
      box.style.cssText = "font-size:11px;line-height:1.6;color:var(--ink2);" +
        "border:1px solid var(--hair);border-radius:6px;padding:8px 10px;" +
        "margin:0 0 12px;white-space:pre-wrap;word-break:break-word";
      var heading = document.createElement("div");
      heading.style.cssText = "font-size:11px;font-weight:500;" +
        "color:var(--mut);margin-bottom:6px";
      heading.textContent = "Live skills (harnessd)";
      box.appendChild(heading);
      mount.insertBefore(box, mount.firstChild);
    }
    fetchJSON("/api/skills").then(function (data) {
      var skills = (data && data.skills) || [];
      while (box.children.length > 1) box.removeChild(box.lastChild);
      var line = document.createElement("div");
      line.textContent = skills.length
        ? skills.length + " installed — " + skills.map(function (s) { return s.name || s.id; }).join(", ")
        : "(none installed)";
      box.appendChild(line);
    }).catch(function () {
      while (box.children.length > 1) box.removeChild(box.lastChild);
      var line = document.createElement("div");
      line.textContent = "unreachable — no live data";
      box.appendChild(line);
    });
  }

  /* -- diff gate: badge + working Apply --------------------------------------- */
  function setDiffBadge(n) {
    var badge = document.querySelector("[data-view='diffgate'] .badge");
    if (badge) badge.textContent = String(n);
    var item = document.querySelector("[data-view='diffgate']");
    if (item) item.setAttribute("aria-label", "Diff Review, " + n + " files");
  }
  function appendApplyControl(taskId) {
    fetchJSON("/api/tasks/" + encodeURIComponent(taskId) + "/diffs").then(function (data) {
      var files = (data && data.files) || [];
      setDiffBadge(files.length);
      appendThreadTurn(function (turn) {
        var p = document.createElement("p");
        p.className = "mono";
        p.style.fontSize = "12px";
        p.style.color = "var(--ink2)";
        p.textContent = "Diff gate: " + files.length + " file(s) changed. " +
          files.map(function (f) { return f.path; }).join(", ");
        turn.appendChild(p);
        var btn = document.createElement("button");
        btn.type = "button";
        btn.className = "btn primary sm";
        btn.textContent = "Apply diffs";
        btn.style.marginTop = "6px";
        btn.addEventListener("click", function () {
          btn.disabled = true;
          btn.textContent = "Applying…";
          fetchJSON("/api/tasks/" + encodeURIComponent(taskId) + "/diffs/apply", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({})
          }).then(function (res) {
            appendThreadLine("Applied: " + ((res && res.applied) || []).join(", ") || "nothing applied");
            hudStatus("DONE", "done");
            setDiffBadge(0);
          }).catch(function (err) {
            appendThreadLine("Apply failed: " + err.message);
            btn.disabled = false;
            btn.textContent = "Apply diffs";
          });
        });
        turn.appendChild(btn);
        var forkBtn = document.createElement("button");
        forkBtn.type = "button";
        forkBtn.className = "btn ghost sm";
        forkBtn.textContent = "Fork task";
        forkBtn.style.marginLeft = "8px";
        forkBtn.style.marginTop = "6px";
        forkBtn.addEventListener("click", function () {
          forkBtn.disabled = true;
          fetchJSON("/api/tasks/" + encodeURIComponent(taskId) + "/fork", {
            method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({})
          }).then(function (res) {
            appendThreadLine("Forked " + taskId + " -> " + res.task_id);
            return fetchJSON("/api/tasks/" + encodeURIComponent(res.task_id));
          }).then(function (nt) {
            userBubble(nt.goal || "fork");
            hudShow(nt.task_id, nt.goal || "fork", nt.title);
            pollTask(nt.task_id, null);
          }).catch(function (err) {
            appendThreadLine("Fork failed: " + err.message);
            forkBtn.disabled = false;
          });
        });
        turn.appendChild(forkBtn);
      });
    }).catch(function () {
      appendThreadLine("Diff gate ready — open DiffGate to review.");
    });
  }

  /* -- benchmarks: live corpus summary ---------------------------------------- */
  function loadLiveBenchmarks() {
    var view = document.getElementById("view-benchmarks");
    if (!view) return;
    var mount = view.querySelector(".view-body") || view;
    var box = document.getElementById("live-benchmarks");
    if (!box) {
      box = document.createElement("div");
      box.id = "live-benchmarks";
      box.className = "mono";
      box.style.cssText = "font-size:11px;line-height:1.6;color:var(--ink2);" +
        "border:1px solid var(--hair);border-radius:6px;padding:8px 10px;margin:0 0 12px;white-space:pre-wrap";
      var heading = document.createElement("div");
      heading.style.cssText = "font-size:11px;font-weight:500;color:var(--mut);margin-bottom:6px";
      heading.textContent = "Live corpus (harnessd)";
      box.appendChild(heading);
      mount.insertBefore(box, mount.firstChild);
    }
    fetchJSON("/api/benchmarks").then(function (d) {
      while (box.children.length > 1) box.removeChild(box.lastChild);
      var line = document.createElement("div");
      line.textContent = d.evaluated
        ? d.format_pass + "/" + d.evaluated + " format-pass (mode: " + (d.mode || "?") +
          ") · judge verdicts: " + (d.judge_verdicts || 0)
        : "no corpus results yet";
      box.appendChild(line);
    }).catch(function () {
      while (box.children.length > 1) box.removeChild(box.lastChild);
      var line = document.createElement("div");
      line.textContent = "unreachable — no live data";
      box.appendChild(line);
    });
  }

  /* -- doctor view + diff gate view: live bodies replace fixture bodies ------- */
  function ensureLiveBox(viewId, boxId, headingText) {
    var view = document.getElementById(viewId);
    if (!view) return null;
    var mount = view.querySelector(".view-body") || view;
    var box = document.getElementById(boxId);
    if (!box) {
      box = document.createElement("div");
      box.id = boxId;
      box.className = "mono";
      box.style.cssText = "font-size:11px;line-height:1.6;color:var(--ink2);" +
        "border:1px solid var(--hair);border-radius:6px;padding:8px 10px;margin:0 0 12px;white-space:pre-wrap";
      var heading = document.createElement("div");
      heading.style.cssText = "font-size:11px;font-weight:500;color:var(--mut);margin-bottom:6px";
      heading.textContent = headingText;
      box.appendChild(heading);
      mount.insertBefore(box, mount.firstChild);
    }
    hideOthers(box);
    return box;
  }
  function hideOthers(box) {
    if (!box) return;
    var view = box.closest("section.view") || document.body;
    var node = box;
    while (node.parentElement && node.parentElement !== view) {
      [...node.parentElement.children].forEach(function (c) { if (c !== node) c.style.display = "none"; });
      node = node.parentElement;
    }
    [...view.children].forEach(function (c) { if (c !== node) c.style.display = "none"; });
  }
  function boxLine(box, text) {
    while (box.children.length > 1) box.removeChild(box.lastChild);
    var line = document.createElement("div");
    line.textContent = text;
    box.appendChild(line);
    return line;
  }
  function loadDoctorView() {
    var box = ensureLiveBox("view-doctor", "live-doctor", "Live probes (Doctor v2)");
    if (!box) return;
    fetchJSON("/api/doctor").then(function (d) {
      while (box.children.length > 1) box.removeChild(box.lastChild);
      var el = document.getElementById("doc-verified");
      if (el) el.textContent = "Last verified just now · D00–D16 probes";
      (d.probes || []).forEach(function (p) {
        var line = document.createElement("div");
        line.textContent = p.id + " " + p.name + " — " + p.status + (p.detail ? " · " + cleanInline(p.detail, 90) : "");
        box.appendChild(line);
      });
      var s = d.summary || {};
      var sum = document.createElement("div");
      sum.style.marginTop = "6px";
      sum.textContent = "Summary: " + (s.pass || 0) + " pass · " + (s.warn || 0) + " warn · " +
        (s.fail || 0) + " fail · manifest " + String(d.manifest_hash || "").slice(0, 12);
      box.appendChild(sum);
    }).catch(function () { boxLine(box, "unreachable — no live data"); });
  }
  function loadLiveDiffGate() {
    var box = ensureLiveBox("view-diffgate", "live-diffgate", "Live diff gate");
    if (!box) return;
    if (!lastTaskId) { boxLine(box, "No gate pending — run a task first."); return; }
    fetchJSON("/api/tasks/" + encodeURIComponent(lastTaskId) + "/diffs").then(function (d) {
      while (box.children.length > 1) box.removeChild(box.lastChild);
      var files = (d && d.files) || [];
      if (!files.length) { boxLine(box, "No changes in " + lastTaskId + "."); return; }
      files.forEach(function (f) {
        var line = document.createElement("div");
        line.textContent = f.path + " · risk=" + (f.risk_level || "?") +
          " (+" + f.additions + "/-" + f.deletions + ")" +
          " · tests=" + ((f.tests || []).join(",") || "none") +
          ((f.risk_reasons || []).length ? " · " + f.risk_reasons.join("; ") : "");
        box.appendChild(line);
        if (f.patch) {
          var pre = document.createElement("div");
          pre.style.cssText = "white-space:pre-wrap;font-size:10.5px;color:var(--mut);margin:2px 0 8px;word-break:break-all";
          pre.textContent = String(f.patch).slice(0, 3000);
          box.appendChild(pre);
        }
      });
      var btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn primary sm";
      btn.textContent = "Apply diffs";
      btn.style.marginTop = "4px";
      btn.addEventListener("click", function () {
        btn.disabled = true;
        fetchJSON("/api/tasks/" + encodeURIComponent(lastTaskId) + "/diffs/apply", {
          method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({})
        }).then(function (res) {
          appendThreadLine("Applied: " + ((res && res.applied) || []).join(", "));
          loadLiveDiffGate();
        }).catch(function (err) { appendThreadLine("Apply failed: " + err.message); btn.disabled = false; });
      });
      box.appendChild(btn);
    }).catch(function () { boxLine(box, "unreachable — no live data"); });
  }

  /* -- session: Start task -> REAL pilot task, polled ------------------------- */
  function findStartButton() {
    var buttons = document.querySelectorAll("button");
    for (var i = 0; i < buttons.length; i++) {
      if ((buttons[i].textContent || "").trim() === "Start task") {
        return buttons[i];
      }
    }
    return document.getElementById("start-task-btn");
  }

  function selectedModel() {
    var el = document.getElementById("model-label");
    var v = el ? (el.textContent || "").trim() : "";
    return /^[A-Za-z0-9._\-/]+$/.test(v) ? v : null;
  }

  var polling = false;
  var threadGen = 0;
  var stepCards = {};
  var pendingClarify = null;

  function argsPath(tool, args) {
    if (!args) return "";
    if (args.path) return String(args.path);
    if (args.command) return cleanInline(String(args.command), 48);
    if (args.query) return cleanInline(String(args.query), 48);
    if (args.url) {
      try { var u = new URL(args.url); return u.host + u.pathname; }
      catch (e) { return cleanInline(String(args.url), 48); }
    }
    if (args.ref) return String(args.ref);
    return "";
  }
  function argsBody(args) {
    if (!args) return "";
    return Object.keys(args).map(function (k) {
      var v = args[k];
      if (typeof v === "string" && v.length > 220) v = v.slice(0, 220) + "… [" + args[k].length + " chars]";
      return k + ": " + v;
    }).join("\n");
  }
  function stepCardEl(stepNo) {
    if (stepCards[stepNo]) return stepCards[stepNo];
    var card = document.createElement("div");
    card.className = "tool-block live-step";
    card.innerHTML = '<button class="tb-head" type="button" aria-expanded="false"><span class="caret" aria-hidden="true">▸</span><span class="tname"></span><span class="tpath"></span><span class="tmeta"></span></button><div class="tb-body" hidden><div class="mono live-step-body" style="font-size:11px;line-height:1.55;color:var(--ink2);white-space:pre-wrap;word-break:break-word"></div></div>';
    card.querySelector(".tb-head").addEventListener("click", function () {
      var body = card.querySelector(".tb-body");
      var open = card.classList.toggle("open");
      body.hidden = !open;
      card.querySelector(".tb-head").setAttribute("aria-expanded", String(open));
    });
    var inner = document.querySelector(".thread-inner");
    if (inner) inner.appendChild(card);
    var thread = document.getElementById("thread");
    if (thread) thread.scrollTop = thread.scrollHeight;
    stepCards[stepNo] = card;
    return card;
  }
  function renderStep(stepNo, tool, args, meta, bodyText) {
    if (stepNo == null) return;
    var card = stepCardEl(stepNo);
    card.querySelector(".tname").textContent = humanTool(tool);
    var p = argsPath(tool, args);
    if (p) card.querySelector(".tpath").textContent = p;
    if (meta != null) card.querySelector(".tmeta").textContent = meta;
    if (bodyText != null) card.querySelector(".live-step-body").textContent = cleanInline(bodyText, 900);
    var thread = document.getElementById("thread");
    if (thread) thread.scrollTop = thread.scrollHeight;
  }
  function userBubble(goal) {
    appendThreadTurn(function (turn) {
      turn.classList.add("turn-user");
      var p = document.createElement("p");
      p.textContent = goal;
      turn.appendChild(p);
    });
  }
  function finalBubble(text) {
    var cleaned = cleanInline(text, 500);
    if (!cleaned) return;
    appendThreadTurn(function (turn) {
      var p = document.createElement("p");
      p.textContent = cleaned;
      turn.appendChild(p);
    });
  }

  function newThread() {
    threadGen++;
    polling = false;
    lastTaskId = null;
    pendingClarify = null;
    stepCards = {};
    var inner = document.querySelector(".thread-inner");
    if (inner) inner.innerHTML = "";
    appendThreadLine("Connected. Describe a task and press Enter.");
    var hud = document.getElementById("hud");
    if (hud) hud.hidden = true;
    var wrap = document.querySelector(".session-wrap");
    if (wrap) wrap.classList.remove("hud-open");
    var badge = document.querySelector("#nav-hud .badge");
    if (badge) badge.textContent = "0";
    var composerEl = document.getElementById("composer-input");
    if (composerEl) composerEl.focus();
  }

  function pollTask(taskId, button) {
    var myGen = threadGen;
    stepCards = {};
    var gateAnnounced = false;
    var clarifyAnnounced = false;
    var errors = 0;
    var finished = false;
    var es = null;
    function finish() {
      if (finished) return;
      finished = true;
      polling = false;
      window.clearInterval(timer);
      if (es) { try { es.close(); } catch (e) {} es = null; }
      hudStop();
      if (button) button.disabled = false;
    }
    function onGate(task) {
      if (gateAnnounced) return;
      gateAnnounced = true;
      hudStatus("AWAITING GATE", "running");
      if (task && task.outcome) finalBubble(task.outcome);
      appendApplyControl(taskId);
      finish();
    }
    function onTerminal(task) {
      var status = (task && task.status) || "";
      hudStatus(status.toUpperCase(), status === "done" ? "done" : "running");
      var outcome = String((task && task.outcome) || "");
      if (status === "done") finalBubble(outcome || "Done.");
      else if (/unparseable|non-JSON|no JSON/.test(outcome)) appendThreadLine("Task failed — model reply invalid (provider hiccup). Press Enter to retry.");
      else if (/max_steps/.test(outcome)) appendThreadLine("Task failed — ran out of steps. Try a smaller goal.");
      else if (/loop/i.test(outcome)) appendThreadLine("Task failed — stuck repeating the same call.");
      else appendThreadLine("Task " + status + (outcome ? ": " + outcome : ""));
      finish();
    }
    function tick() {
      if (myGen !== threadGen) {
        window.clearInterval(timer);
        if (es) { try { es.close(); } catch (e) {} es = null; }
        return;
      }
      fetchJSON("/api/tasks/" + encodeURIComponent(taskId)).then(function (task) {
        errors = 0;
        if (task && task.title) {
          var _titleEl = document.querySelector("#hud .ttitle");
          if (_titleEl) _titleEl.textContent = task.title;
        }
        ((task && task.steps) || []).forEach(function (step) {
          var no = step.seq_in_task;
          if (no == null) return;
          var meta = step.status === "done" || step.kind === "pilot_final"
            ? (step.latency_ms != null ? "done · " + (step.latency_ms / 1000).toFixed(1) + "s" : "done")
            : String(step.status || "");
          renderStep(step.step_id || no, step.tool_name || "step", null, meta, stepCards[step.step_id || no] ? null : (step.error_class || ""));
        });
        var status = (task && task.status) || "";
        if (status === "awaiting_clarification" && !clarifyAnnounced) {
          clarifyAnnounced = true;
          pendingClarify = taskId;
          appendThreadLine("Kyoudai needs clarification: " + cleanInline(task.outcome || "", 200) +
            " — answer in the composer and press Enter.");
          finish();
        } else if (status === "awaiting_gate") onGate(task);
        else if (status === "done" || status === "failed" || status === "cancelled") onTerminal(task);
      }).catch(function () {
        errors += 1;
        if (errors >= 5) {
          appendThreadLine("Task " + taskId + ": lost contact with harnessd");
          finish();
        }
      });
    }
    var timer = window.setInterval(tick, 800);
    tick();
    try {
      es = new EventSource("/api/tasks/" + encodeURIComponent(taskId) + "/events?after=0");
      es.onmessage = function (ev) {
        var d;
        try { d = JSON.parse(ev.data); } catch (e) { return; }
        if (!d || d.type !== "step") return;
        var body = "";
        if (d.summary) body += cleanInline(String(d.summary), 300) + "\n";
        if (d.args) body += argsBody(d.args);
        else if (d.result && d.result.summary) body += cleanInline(String(d.result.summary), 300);
        renderStep(taskId + "/s" + d.step + (d.tool === "judge" ? "/judge" : ""), d.tool || "step", d.args || null, d.status === "running" ? "running…" : String(d.status || ""), body || null);
      };
      es.onerror = function () { /* snapshot poll remains authoritative */ };
    } catch (e) { es = null; }
  }

  function onStartTask(event) {
    if (event) event.preventDefault();
    if (polling) return;
    var composer = document.getElementById("composer-input");
    var goal = composer && composer.value ? composer.value.trim() : "";
    if (!goal) {
      appendThreadLine("Describe a task in the composer first.");
      if (composer) composer.focus();
      return;
    }
    var button = findStartButton();
    if (pendingClarify) {
      var clarifyId = pendingClarify;
      pendingClarify = null;
      polling = true;
      if (button) button.disabled = true;
      fetchJSON("/api/tasks/" + encodeURIComponent(clarifyId) + "/clarify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ answer: goal })
      }).then(function () {
        userBubble(goal);
        if (composer) composer.value = "";
        hudShow(clarifyId, goal);
        pollTask(clarifyId, button);
      }).catch(function (err) {
        polling = false;
        pendingClarify = clarifyId;
        if (button) button.disabled = false;
        appendThreadLine("Clarification failed: " + err.message);
      });
      return;
    }
    polling = true;
    if (button) button.disabled = true;
    var body = { goal: goal, workspace_dir: WORKSPACE, pilot: "tagflow" };
    var model = selectedModel();
    if (model) body.model = model;
    var modeEl = document.getElementById("mode-label");
    if (modeEl) body.mode = (modeEl.textContent || "").trim().toLowerCase();
    var effEl = document.getElementById("effort-label");
    if (effEl) body.effort = (effEl.textContent || "").trim().toLowerCase();
    fetchJSON("/api/tasks", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body)
    }).then(function (data) {
      var taskId = data && data.task_id;
      if (!taskId) throw new Error("no task_id in response");
      if (button) delete button.dataset.wsRetried;
      lastTaskId = taskId;
      userBubble(goal);
      if (composer) {
        composer.value = "";
        composer.dispatchEvent(new Event("input", { bubbles: true }));
      }
      hudShow(taskId, goal, data && data.title);
      pollTask(taskId, button);
    }).catch(function (err) {
      polling = false;
      if (button) button.disabled = false;
      appendThreadLine("Live task could not start: " + err.message);
      if (/workspace_dir not found/.test(err.message || "")) {
        // Stale workspace path in localStorage (deleted dir): reset
        // to the daemon default and retry once automatically.
        var badWs = WORKSPACE;
        WORKSPACE = ".";
        try { localStorage.removeItem("kyoudai-workspace"); } catch (e) {}
        var wsInput = document.getElementById("sb-ws");
        if (wsInput) wsInput.value = ".";
        appendThreadLine("Workspace '" + badWs + "' no longer exists — reset to '.' (daemon dir). Retrying…");
        if (button && !button.dataset.wsRetried) {
          button.dataset.wsRetried = "1";
          setTimeout(function () { onStartTask(); }, 500);
        }
      }
    });
  }

  /* -- nav hooks -------------------------------------------------------------- */
  function hookNav() {
    document.querySelectorAll("[data-view], [data-goto]").forEach(function (el) {
      el.addEventListener("click", function () {
        var target = el.getAttribute("data-view") || el.getAttribute("data-goto");
        if (target === "ledger") loadLiveLedger();
        if (target === "doctor") { loadDoctor(); loadDoctorView(); }
        if (target === "skills") loadLiveSkills();
        if (target === "benchmarks") loadLiveBenchmarks();
        if (target === "diffgate") loadLiveDiffGate();
      });
    });
  }

  /* The mockup script auto-spawns a fake subagent card into the thread a few
     seconds after load. In live mode that card is noise on top of real steps —
     remove ecc-* spawn cards as they appear. */
  function guardFixtureSpawns() {
    var inner = document.querySelector(".thread-inner");
    if (!inner || !("MutationObserver" in window)) return;
    var obs = new MutationObserver(function () {
      inner.querySelectorAll(".tb-head[data-agent^='ecc-']").forEach(function (h) {
        var card = h.closest(".tool-block") || h;
        card.remove();
      });
      document.querySelectorAll("#sa-panel-list [data-name^='ecc-']").forEach(function (r) { r.remove(); });
    });
    obs.observe(inner, { childList: true, subtree: true });
    var panel = document.getElementById("sa-panel-list");
    if (panel) obs.observe(panel, { childList: true, subtree: true });
    var hud = document.getElementById("hud");
    var chip = document.getElementById("hud-chip");
    if (hud) obs.observe(hud, { attributes: true, attributeFilter: ["hidden"] });
    if (chip) obs.observe(chip, { attributes: true, attributeFilter: ["hidden"] });
    var hudObs = new MutationObserver(function () {
      if (!taskStarted) {
        if (hud && !hud.hidden) hud.hidden = true;
        if (chip && !chip.hidden) chip.hidden = true;
      }
    });
    if (hud) hudObs.observe(hud, { attributes: true, attributeFilter: ["hidden"] });
    if (chip) hudObs.observe(chip, { attributes: true, attributeFilter: ["hidden"] });
  }

  onReady(function () {
    try { guardFixtureSpawns(); } catch (e) { /* fixture rendering wins */ }
    try { checkHealth(); } catch (e) { /* fixture rendering wins */ }
    try {
      var _notifySeen = null;
      window.setInterval(function () {
        if (!live) return;
        fetch("/api/notifications?limit=20").then(function (r) { return r.json(); })
          .then(function (d) {
            var recs = (d && d.notifications) || [];
            var mx = recs.reduce(function (m, n) { return Math.max(m, n.ts_ms || 0); }, 0);
            if (_notifySeen === null) { _notifySeen = mx; return; }
            recs.filter(function (n) { return (n.ts_ms || 0) > _notifySeen; })
              .forEach(function (n) { appendThreadLine("Notice: " + n.message); });
            if (mx > _notifySeen) _notifySeen = mx;
          }).catch(function () {});
      }, 15000);
    } catch (e) { /* fixture rendering wins */ }
    try { hookNav(); } catch (e) { /* fixture rendering wins */ }
    try {
      var startBtn = findStartButton();
      if (startBtn) startBtn.addEventListener("click", onStartTask);
    } catch (e) { /* fixture rendering wins */ }
    try {
      var ntBtn = document.getElementById("new-thread-btn");
      if (ntBtn) ntBtn.addEventListener("click", function () { newThread(); });
    } catch (e) { /* fixture rendering wins */ }
    try {
      var composerEl = document.getElementById("composer-input");
      if (composerEl) composerEl.addEventListener("keydown", function (e) {
        if (e.key !== "Enter" || e.shiftKey) return;
        var pop = document.getElementById("picker-pop");
        if (pop && !pop.hidden) return; /* picker open: Enter chooses there */
        e.preventDefault();
        onStartTask(e);
      });
    } catch (e) { /* fixture rendering wins */ }
  });
})();
