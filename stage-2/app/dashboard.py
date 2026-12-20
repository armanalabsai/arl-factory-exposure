"""The operations dashboard: one self-contained page that reads the service's own API."""

PAGE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Exposure - operations dashboard</title>
<style>
  :root {
    --bg: #f4f6f9; --panel: #ffffff; --ink: #172033; --muted: #5b6577; --line: #dbe1ea;
    --accent: #2457d6; --accent-ink: #ffffff; --open: #2a6f4a; --open-bg: #e3f4ea;
    --overdue: #9a5b00; --overdue-bg: #fff0d6; --exploited: #a3202e; --exploited-bg: #fde4e7;
    --focus: #f2a900;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg: #10151f; --panel: #181f2c; --ink: #e8edf6; --muted: #9aa6bb; --line: #2b3548;
      --accent: #6e93ff; --accent-ink: #0b1020; --open: #7ad6a2; --open-bg: #17342a;
      --overdue: #f4c36a; --overdue-bg: #3a2d12; --exploited: #ff8a97; --exploited-bg: #3d1a20;
    }
  }
  * { box-sizing: border-box; }
  body { margin: 0; background: var(--bg); color: var(--ink);
         font: 15px/1.5 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
  header { padding: 20px clamp(16px, 4vw, 40px) 4px; }
  h1 { margin: 0; font-size: 1.5rem; letter-spacing: -0.01em; }
  .lede { margin: 2px 0 0; color: var(--muted); }
  main { padding: 16px clamp(16px, 4vw, 40px) 40px; display: grid; gap: 16px; max-width: 1200px;
         grid-template-columns: minmax(0, 1fr); }
  .panel { background: var(--panel); border: 1px solid var(--line); border-radius: 10px;
           padding: 16px; }
  .controls { display: flex; flex-wrap: wrap; gap: 12px; align-items: flex-end; }
  .field { display: grid; gap: 4px; flex: 1 1 220px; min-width: 0; }
  .field.narrow { flex: 0 1 200px; }
  label { font-size: 0.8rem; font-weight: 600; color: var(--muted); text-transform: uppercase;
          letter-spacing: 0.04em; }
  input, select, button { font: inherit; color: inherit; }
  input, select { width: 100%; padding: 9px 10px; border: 1px solid var(--line);
                  border-radius: 8px; background: var(--bg); }
  #token { -webkit-text-security: disc; }
  button { padding: 9px 16px; border-radius: 8px; border: 1px solid var(--line);
           background: var(--panel); cursor: pointer; font-weight: 600; }
  button.primary { background: var(--accent); color: var(--accent-ink); border-color: var(--accent); }
  button:disabled { opacity: 0.55; cursor: progress; }
  :focus-visible { outline: 3px solid var(--focus); outline-offset: 2px; }
  .banner { padding: 10px 12px; border-radius: 8px; font-weight: 600; }
  .banner[hidden], [hidden] { display: none !important; }
  .error { background: var(--exploited-bg); color: var(--exploited); }
  .status { color: var(--muted); }
  .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; }
  .card { background: var(--panel); border: 1px solid var(--line); border-radius: 10px;
          padding: 12px 14px; }
  .card .name { font-size: 0.78rem; font-weight: 600; color: var(--muted);
                text-transform: uppercase; letter-spacing: 0.04em; }
  .card .value { font-size: 1.7rem; font-weight: 700; font-variant-numeric: tabular-nums;
                 overflow-wrap: anywhere; }
  .scroll { overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; min-width: 640px; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--line);
           white-space: nowrap; }
  th { font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); }
  td.num { font-variant-numeric: tabular-nums; }
  .badge { display: inline-block; padding: 1px 9px; border-radius: 999px; font-size: 0.85rem;
           font-weight: 600; }
  .badge.open { color: var(--open); background: var(--open-bg); }
  .badge.overdue { color: var(--overdue); background: var(--overdue-bg); }
  .badge.exploited { color: var(--exploited); background: var(--exploited-bg); }
  .empty, .note { color: var(--muted); padding: 12px 2px 0; }
  .intro { text-align: center; color: var(--muted); padding: 28px 8px; }
</style>
</head>
<body>
<header>
  <h1>Exposure</h1>
  <p class="lede">Open exposures across the fleet, for operations.</p>
</header>
<main>
  <section class="panel" aria-label="Connection">
    <form class="controls" id="controls" autocomplete="off">
      <div class="field">
        <label for="token">Ops token</label>
        <input id="token" type="text" data-testid="dashboard-token" spellcheck="false"
               autocomplete="off" placeholder="Paste the ops token">
      </div>
      <div class="field narrow">
        <label for="ecosystem">Ecosystem</label>
        <select id="ecosystem" data-testid="exposures-ecosystem">
          <option value="">All ecosystems</option>
          <option value="plain">plain</option>
          <option value="wren">wren</option>
          <option value="heron">heron</option>
          <option value="crane">crane</option>
        </select>
      </div>
      <button type="submit" class="primary" id="open" data-testid="dashboard-open">Open</button>
      <button type="button" id="refresh" data-testid="dashboard-refresh">Refresh</button>
    </form>
    <p class="banner error" id="error" role="alert" data-testid="dashboard-error" hidden></p>
    <p class="status" id="status" role="status" aria-live="polite"></p>
  </section>

  <p class="intro" id="intro">Enter the ops token and press Open to read the fleet.</p>

  <div id="fleet" hidden>
    <section class="cards" aria-label="Summary">
      <div class="card"><div class="name">Day</div>
        <div class="value" data-testid="summary-day"></div></div>
      <div class="card"><div class="name">Open exposures</div>
        <div class="value" data-testid="summary-open-exposures"></div></div>
      <div class="card"><div class="name">Overdue</div>
        <div class="value" data-testid="summary-overdue"></div></div>
      <div class="card"><div class="name">Exploited, open</div>
        <div class="value" data-testid="summary-exploited-open"></div></div>
      <div class="card"><div class="name">Risk</div>
        <div class="value" data-testid="summary-risk"></div></div>
    </section>

    <section class="panel" aria-label="Exposures" style="margin-top: 16px">
      <div class="scroll">
        <table>
          <thead><tr><th>Deployment</th><th>Advisory</th><th>Package</th><th>Version</th>
            <th>Opened</th><th>Fix by</th><th>State</th></tr></thead>
          <tbody data-testid="exposures" id="rows"></tbody>
        </table>
      </div>
      <p class="empty" id="empty" data-testid="exposures-empty" hidden>
        No open exposures here.</p>
      <p class="note" id="more" hidden>Showing the first 50 exposures.</p>
    </section>
  </div>
</main>
<script>
(function () {
  "use strict";
  var LIMIT = 50;
  var el = {
    token: document.getElementById("token"), eco: document.getElementById("ecosystem"),
    open: document.getElementById("open"), refresh: document.getElementById("refresh"),
    error: document.getElementById("error"), status: document.getElementById("status"),
    intro: document.getElementById("intro"), fleet: document.getElementById("fleet"),
    rows: document.getElementById("rows"), empty: document.getElementById("empty"),
    more: document.getElementById("more")
  };
  var summary = {
    "day": "summary-day", "open_exposures": "summary-open-exposures",
    "overdue": "summary-overdue", "exploited_open": "summary-exploited-open",
    "risk": "summary-risk"
  };
  var opened = false;
  var serial = 0;

  function byTest(id) { return document.querySelector('[data-testid="' + id + '"]'); }

  function show(message) {
    el.error.textContent = message;
    el.error.hidden = false;
    el.fleet.hidden = true;
    el.intro.hidden = true;
    el.rows.textContent = "";
    el.status.textContent = "";
    opened = false;
  }

  function busy(on) {
    el.open.disabled = on;
    el.refresh.disabled = on;
    if (on) { el.status.textContent = "Loading..."; }
  }

  function get(path, token) {
    return fetch(path, { headers: { "Authorization": "Bearer " + token }, cache: "no-store" });
  }

  function cell(row, id, text, className) {
    var td = document.createElement("td");
    td.textContent = text;
    if (className) { td.className = className; }
    if (id) { td.setAttribute("data-testid", id); }
    row.appendChild(td);
    return td;
  }

  function stateOf(item) { return item.exploited ? "exploited" : item.overdue ? "overdue" : "open"; }

  function paint(sum, list) {
    Object.keys(summary).forEach(function (name) {
      byTest(summary[name]).textContent = String(sum[name]);
    });
    el.rows.textContent = "";
    list.exposures.forEach(function (item) {
      var id = "exposure-" + item.deployment_id + "/" + item.advisory_id;
      var row = document.createElement("tr");
      row.setAttribute("data-testid", id);
      cell(row, null, item.deployment_id);
      cell(row, null, item.advisory_id);
      cell(row, id + "-package", item.ecosystem + " " + item.package);
      cell(row, id + "-version", item.version);
      cell(row, null, String(item.opened_day), "num");
      cell(row, id + "-due", String(item.fix_by), "num");
      var badge = document.createElement("span");
      badge.className = "badge " + stateOf(item);
      badge.textContent = stateOf(item);
      cell(row, id + "-state", "").appendChild(badge);
      el.rows.appendChild(row);
    });
    el.empty.hidden = list.exposures.length > 0;
    el.more.hidden = !list.has_more;
    el.fleet.hidden = false;
    el.intro.hidden = true;
    el.error.hidden = true;
    el.status.textContent = "Day " + sum.day + ": " + sum.open_exposures + " open exposures.";
  }

  function load() {
    var token = el.token.value.trim();
    var mine = ++serial;
    el.error.hidden = true;
    busy(true);
    var query = "/exposures?limit=" + LIMIT +
      (el.eco.value ? "&ecosystem=" + encodeURIComponent(el.eco.value) : "");
    Promise.all([get("/summary", token), get(query, token)]).then(function (answers) {
      if (mine !== serial) { return null; }
      var bad = answers.filter(function (answer) { return !answer.ok; })[0];
      if (bad) {
        show(bad.status === 401 || bad.status === 403
          ? "That is not the ops token. Check it and press Open again."
          : "The service could not give the fleet (" + bad.status + "). Try again.");
        return null;
      }
      return Promise.all([answers[0].json(), answers[1].json()]).then(function (data) {
        if (mine !== serial) { return; }
        paint(data[0], data[1]);
        opened = true;
      });
    }).catch(function () {
      if (mine === serial) { show("The service could not be reached. Try again."); }
    }).then(function () {
      if (mine === serial) { busy(false); }
    });
  }

  document.getElementById("controls").addEventListener("submit", function (event) {
    event.preventDefault();
    load();
  });
  el.refresh.addEventListener("click", load);
  el.eco.addEventListener("change", function () { if (opened) { load(); } });
}());
</script>
</body>
</html>
"""
