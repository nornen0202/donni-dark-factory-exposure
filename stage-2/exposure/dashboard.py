"""The operations dashboard: one self-contained page (no request leaves this host).

The page reads `GET /summary` and `GET /exposures` with the ops token typed into it, in the
browser, and shows the summary and the first 50 exposures of the chosen ecosystem.
"""

_HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Exposure dashboard</title>
<style>
  body { font: 15px/1.4 system-ui, sans-serif; margin: 1.5rem auto; max-width: 62rem; padding: 0 1rem;
         color: #1b2530; }
  h1 { font-size: 1.4rem; }
  [hidden] { display: none !important; }
  .bar { display: flex; flex-wrap: wrap; gap: .5rem; align-items: center; margin-bottom: 1rem; }
  input, select, button { font: inherit; padding: .35rem .6rem; }
  #error { background: #fde8e8; border: 1px solid #c53030; color: #7b1d1d; padding: .5rem .75rem;
           border-radius: 4px; margin-bottom: 1rem; }
  .summary { display: grid; grid-template-columns: repeat(auto-fit, minmax(9rem, 1fr)); gap: .75rem;
             margin-bottom: 1rem; }
  .summary div { border: 1px solid #c8d1db; border-radius: 4px; padding: .5rem .75rem; }
  .summary b { display: block; font-size: 1.25rem; }
  .row { display: grid; grid-template-columns: 8rem 10rem 1fr 9rem 5rem 6rem; gap: .5rem;
         padding: .3rem .5rem; border-bottom: 1px solid #e3e8ee; }
  .head { font-weight: 600; background: #f3f6f9; }
  .state-exploited { color: #b00020; font-weight: 600; }
  .state-overdue { color: #b25b00; font-weight: 600; }
</style>
</head>
<body>
<h1>Exposure dashboard</h1>
<div class="bar">
  <label>Ops token <input type="text" data-testid="dashboard-token" autocomplete="off" spellcheck="false"></label>
  <button type="button" data-testid="dashboard-open">Open</button>
  <button type="button" data-testid="dashboard-refresh">Refresh</button>
  <label>Ecosystem
    <select data-testid="exposures-ecosystem">
      <option value="">Every ecosystem</option>
      <option value="plain">plain</option>
      <option value="wren">wren</option>
      <option value="heron">heron</option>
      <option value="crane">crane</option>
    </select>
  </label>
</div>
<div id="error" role="alert" data-testid="dashboard-error" hidden></div>
<section id="fleet" hidden>
  <div class="summary">
    <div>Day <b data-testid="summary-day"></b></div>
    <div>Open exposures <b data-testid="summary-open-exposures"></b></div>
    <div>Overdue <b data-testid="summary-overdue"></b></div>
    <div>Exploited open <b data-testid="summary-exploited-open"></b></div>
    <div>Risk <b data-testid="summary-risk"></b></div>
  </div>
  <div class="row head"><span>Deployment</span><span>Advisory</span><span>Package</span><span>Version</span><span>Fix by</span><span>State</span></div>
  <div id="exposures" data-testid="exposures"></div>
</section>
<script>
(function () {
  "use strict";
  var tokenInput = document.querySelector('[data-testid="dashboard-token"]');
  var ecosystem = document.querySelector('[data-testid="exposures-ecosystem"]');
  var errorBox = document.getElementById("error");
  var fleet = document.getElementById("fleet");
  var rows = document.getElementById("exposures");
  var openedWith = null;
  var latest = 0;

  function show(name, value) {
    document.querySelector('[data-testid="summary-' + name + '"]').textContent = String(value);
  }

  function cell(id, suffix, text, extra) {
    var span = document.createElement("span");
    span.setAttribute("data-testid", id + "-" + suffix);
    span.textContent = text;
    if (extra) { span.className = extra; }
    return span;
  }

  function render(summary, exposures) {
    show("day", summary.day);
    show("open-exposures", summary.open_exposures);
    show("overdue", summary.overdue);
    show("exploited-open", summary.exploited_open);
    show("risk", summary.risk);
    rows.textContent = "";
    exposures.forEach(function (one) {
      var id = "exposure-" + one.deployment_id + "/" + one.advisory_id;
      var state = one.exploited ? "exploited" : (one.overdue ? "overdue" : "open");
      var row = document.createElement("div");
      row.className = "row";
      row.setAttribute("data-testid", id);
      var deployment = document.createElement("span");
      deployment.textContent = one.deployment_id;
      var advisory = document.createElement("span");
      advisory.textContent = one.advisory_id;
      row.appendChild(deployment);
      row.appendChild(advisory);
      row.appendChild(cell(id, "package", one.ecosystem + " " + one.package));
      row.appendChild(cell(id, "version", one.version));
      row.appendChild(cell(id, "due", String(one.fix_by)));
      row.appendChild(cell(id, "state", state, "state-" + state));
      rows.appendChild(row);
    });
    errorBox.hidden = true;
    fleet.hidden = false;
  }

  function fail(message) {
    fleet.hidden = true;
    rows.textContent = "";
    openedWith = null;
    errorBox.textContent = message;
    errorBox.hidden = false;
  }

  async function read(path, headers) {
    var response = await fetch(path, { headers: headers, cache: "no-store" });
    if (response.status === 401 || response.status === 403) {
      throw new Error("That token is not the ops token.");
    }
    if (!response.ok) { throw new Error("The service answered " + response.status + "."); }
    return response.json();
  }

  async function load(keepToken) {
    var mine = ++latest;
    var token = tokenInput.value || (keepToken && openedWith) || "";
    try {
      var headers = { "Authorization": "Bearer " + token };
      var summary = await read("/summary", headers);
      var query = "limit=50" + (ecosystem.value ? "&ecosystem=" + encodeURIComponent(ecosystem.value) : "");
      var listed = await read("/exposures?" + query, headers);
      if (mine !== latest) { return; }
      openedWith = token;
      render(summary, listed.exposures);
    } catch (problem) {
      if (mine === latest) { fail(problem.message || "The fleet could not be read."); }
    }
  }

  document.querySelector('[data-testid="dashboard-open"]').addEventListener("click", function () { load(false); });
  document.querySelector('[data-testid="dashboard-refresh"]').addEventListener("click", function () { load(true); });
  ecosystem.addEventListener("change", function () { if (openedWith !== null) { load(true); } });
}());
</script>
</body>
</html>
"""

PAGE = _HTML.encode("utf-8")
