const $ = id => document.getElementById(id);
let scan = null;
let level = "All";

function el(tag, text) {
  const e = document.createElement(tag);
  if (text !== undefined) e.textContent = text;
  return e;
}

function draw() {
  if (!scan) return;
  const all = scan.findings;
  const query = $("search").value.toLowerCase();
  $("info").textContent = `${scan.target}: ${scan.files_scanned} files scanned on ${scan.scanned_at}`;

  $("cards").replaceChildren(...["All", "Critical", "High", "Medium"].map(name => {
    const count = name === "All" ? all.length : all.filter(f => f.severity === name).length;
    const button = el("button", `${name}: ${count}`);
    button.className = name === level ? "active" : "";
    button.onclick = () => { level = name; draw(); };
    return button;
  }));

  const shown = all.filter(f => (level === "All" || f.severity === level) &&
    `${f.file} ${f.rule}`.toLowerCase().includes(query));

  const counts = {};
  shown.forEach(f => counts[f.rule] = (counts[f.rule] || 0) + 1);
  const max = Math.max(1, ...Object.values(counts));
  $("rules").replaceChildren(...Object.entries(counts).map(([rule, n]) => {
    const row = el("div");
    row.className = "bar";
    const fill = el("i");
    fill.style.width = (n / max * 300) + "px";
    row.append(el("span", rule), fill, el("b", n));
    return row;
  }));

  $("rows").replaceChildren(...shown.map(f => {
    const row = el("tr"); row.className = f.severity;
    [f.severity, f.file, f.line, f.rule, f.masked_value].forEach(v => row.append(el("td", v)));
    return row;
  }));
}

async function getJson(url) {
  const response = await fetch(url);
  if (!response.ok) throw new Error(response.status);
  return response.json();
}

async function loadScan() {
  scan = await getJson(`/api/scans/${$("scan").value}`);
  draw();
}

async function start() {
  const scans = await getJson("/api/scans");
  if (!scans.length) {
    $("info").textContent = "No saved scans yet. Run a scan first.";
    return;
  }
  $("scan").replaceChildren(...scans.map(s => {
    const option = el("option", `Scan ${s.id}: ${s.target}`);
    option.value = s.id;
    return option;
  }));
  await loadScan();
}

const failed = () => $("info").textContent = "Could not load the scan data.";
$("scan").onchange = () => loadScan().catch(failed);
$("search").oninput = draw;
start().catch(failed);


;{ // THEME SWITCH
  const toggle = document.createElement("button");
  toggle.type = "button";
  toggle.className = "theme-toggle";
  const setTheme = theme => {
    document.documentElement.dataset.theme = theme;
    toggle.textContent = theme === "dark" ? "Light mode" : "Dark mode";
    try { localStorage.setItem("theme", theme); } catch (error) {}
  };
  let saved = "dark";
  try { saved = localStorage.getItem("theme") || "dark"; } catch (error) {}
  setTheme(saved);
  toggle.onclick = () => setTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark");
  document.body.append(toggle);
}
