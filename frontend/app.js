const pages = [
  ["dashboard", "Dashboard", "▦"],
  ["targets", "Targets", "◎"],
  ["proxy", "Proxy", "⇄"],
  ["scanner", "Scanner", "⌕"],
  ["repeater", "Repeater", "↻"],
  ["decoder", "Decoder / Compare", "⌘"],
  ["interactions", "Interactions", "◉"],
  ["history", "History", "◷"],
  ["browser", "Browser", "▣"],
];

const state = { page: "dashboard", data: null, selectedId: null, detailTab: "request", decodeMode: "base64" };
const byId = (id) => document.getElementById(id);
const invoke = async (command, args = {}) => {
  if (!window.__TAURI__?.core?.invoke) throw new Error("Open this app through its Tauri desktop window.");
  return window.__TAURI__.core.invoke(command, args);
};
const text = (element, value) => { element.textContent = value == null ? "" : String(value); };
const esc = (value) => String(value ?? "");

function toast(message) {
  const element = byId("toast");
  text(element, message);
  element.classList.add("visible");
  window.clearTimeout(toast.timer);
  toast.timer = window.setTimeout(() => element.classList.remove("visible"), 2600);
}

function navigate(page) {
  state.page = page;
  document.querySelectorAll(".nav-link[data-page]").forEach((item) => item.classList.toggle("active", item.dataset.page === page));
  const definition = pages.find(([id]) => id === page);
  text(byId("page-title"), definition ? definition[1] : "Settings");
  renderPage();
}

function makeNavigation() {
  const nav = byId("navigation");
  nav.replaceChildren();
  for (const [id, label, icon] of pages) {
    const button = document.createElement("button");
    button.className = "nav-link";
    button.dataset.page = id;
    const symbol = document.createElement("span");
    symbol.className = "nav-icon";
    text(symbol, icon);
    const name = document.createElement("span");
    text(name, label);
    button.append(symbol, name);
    button.addEventListener("click", () => navigate(id));
    nav.append(button);
  }
}

function panel(title, body, subtitle = "") {
  const element = document.createElement("section");
  element.className = "panel";
  const header = document.createElement("div");
  header.className = "panel-header";
  const titleBox = document.createElement("div");
  const heading = document.createElement("h2");
  text(heading, title);
  titleBox.append(heading);
  if (subtitle) {
    const description = document.createElement("p");
    text(description, subtitle);
    titleBox.append(description);
  }
  header.append(titleBox);
  element.append(header);
  const content = document.createElement("div");
  content.className = "panel-body";
  if (typeof body === "string") content.textContent = body;
  else content.append(body);
  element.append(content);
  return element;
}

function heading(title, description, buttonText, action) {
  const element = document.createElement("div");
  element.className = "page-heading";
  const copy = document.createElement("div");
  const eyebrow = document.createElement("div");
  eyebrow.className = "eyebrow";
  text(eyebrow, "SENTINEL / LOCAL LAB");
  const h1 = document.createElement("h1");
  text(h1, title);
  const p = document.createElement("p");
  text(p, description);
  copy.append(eyebrow, h1, p);
  element.append(copy);
  if (buttonText) {
    const button = document.createElement("button");
    button.className = "button primary";
    text(button, buttonText);
    button.addEventListener("click", action);
    element.append(button);
  }
  return element;
}

function records() { return state.data?.traffic ?? []; }
function findings() { return records().flatMap((record) => record.findings.map((item) => ({ ...item, path: record.path, id: record.id }))); }

function stat(label, value, note, icon) {
  const box = document.createElement("div");
  box.className = "stat-card";
  const top = document.createElement("div");
  top.className = "stat-top";
  const labelNode = document.createElement("span");
  text(labelNode, label);
  const iconNode = document.createElement("span");
  iconNode.className = "stat-icon";
  text(iconNode, icon);
  top.append(labelNode, iconNode);
  const valueNode = document.createElement("strong");
  valueNode.className = "stat-value";
  text(valueNode, value);
  if (note) {
    const noteNode = document.createElement("span");
    noteNode.className = "stat-note";
    text(noteNode, note);
    valueNode.append(noteNode);
  }
  box.append(top, valueNode);
  return box;
}

function trafficRow(record) {
  const tr = document.createElement("tr");
  tr.addEventListener("click", () => { state.selectedId = record.id; navigate("proxy"); });
  const cells = [
    ["method", record.method],
    ["path-cell", record.path],
    ["host-cell", record.host],
    ["", record.statusCode],
  ];
  for (const [className, value] of cells) {
    const td = document.createElement("td");
    if (className) {
      const span = document.createElement("span");
      span.className = className;
      text(span, value);
      td.append(span);
    } else {
      const badge = document.createElement("span");
      badge.className = "status-chip";
      text(badge, value);
      td.append(badge);
    }
    tr.append(td);
  }
  return tr;
}

function findingItem(item) {
  const row = document.createElement("div");
  row.className = "finding-item";
  const icon = document.createElement("span");
  icon.className = "finding-mark";
  text(icon, "!");
  const copy = document.createElement("div");
  const title = document.createElement("strong");
  text(title, item.title);
  const info = document.createElement("small");
  text(info, `${item.path ?? item.url ?? ""} · ${item.severity}`);
  copy.append(title, info);
  row.append(icon, copy);
  return row;
}

function renderDashboard() {
  const content = byId("page-content");
  const title = heading("Welcome to Sentinel", "A local-only security workspace for learning from safe demo traffic.", "＋  Load demo traffic", loadDemoTraffic);
  const welcome = document.createElement("div");
  welcome.className = "welcome-card";
  const welcomeCopy = document.createElement("div");
  const welcomeTitle = document.createElement("h2");
  text(welcomeTitle, "Your isolated testing lab is ready");
  const welcomeDescription = document.createElement("p");
  text(welcomeDescription, "Explore synthetic requests and responses, try passive header checks, edit a captured request, and replay it inside the simulator. No request leaves this app.");
  welcomeCopy.append(welcomeTitle, welcomeDescription);
  const mark = document.createElement("div");
  mark.className = "welcome-mark";
  text(mark, "⌘");
  welcome.append(welcomeCopy, mark);
  const stats = document.createElement("div");
  stats.className = "stats-grid";
  stats.append(
    stat("CAPTURED REQUESTS", records().length, "synthetic samples", "⇄"),
    stat("PASSIVE FINDINGS", findings().length, "from demo responses", "⌕"),
    stat("TARGETS", "1", "loopback demo only", "◎"),
    stat("PROXY STATUS", state.data?.paused ? "Paused" : "Ready", "simulator", "◉"),
  );
  const grid = document.createElement("div");
  grid.className = "dashboard-grid";
  const trafficBody = document.createElement("div");
  const table = document.createElement("table");
  table.className = "traffic-table";
  const thead = document.createElement("thead");
  const headerRow = document.createElement("tr");
  for (const label of ["METHOD", "PATH", "HOST", "STATUS"]) {
    const th = document.createElement("th");
    text(th, label);
    headerRow.append(th);
  }
  thead.append(headerRow);
  const tbody = document.createElement("tbody");
  records().slice(0, 5).forEach((record) => tbody.append(trafficRow(record)));
  table.append(thead, tbody);
  trafficBody.append(table);
  if (!records().length) trafficBody.append(emptyState("No demo requests loaded", "Load the synthetic sample set to explore the workbench."));
  const trafficPanel = panel("Recent traffic", trafficBody, "Local simulator transactions");
  const findingsBody = document.createElement("div");
  findingsBody.className = "finding-list";
  findings().slice(0, 5).forEach((item) => findingsBody.append(findingItem(item)));
  if (!findings().length) findingsBody.append(emptyState("No passive findings", "Checks run only against captured demo responses."));
  const findingPanel = panel("Passive findings", findingsBody, "Safe response-header checks only");
  grid.append(trafficPanel, findingPanel);
  content.replaceChildren(title, welcome, stats, grid);
}

function emptyState(title, description) {
  const box = document.createElement("div");
  box.className = "empty-state";
  const strong = document.createElement("strong");
  text(strong, title);
  const info = document.createElement("span");
  text(info, description);
  box.append(strong, info);
  return box;
}

function renderTargets() {
  const content = byId("page-content");
  content.replaceChildren(heading("Targets", "Only loopback addresses are accepted. Target validation never makes a network connection."));
  const layout = document.createElement("div");
  layout.className = "dashboard-grid";
  const form = document.createElement("div");
  const label = document.createElement("label");
  label.className = "field-label";
  label.htmlFor = "target-url";
  text(label, "TARGET URL");
  const input = document.createElement("input");
  input.id = "target-url";
  input.className = "input";
  input.value = "http://127.0.0.1:4173";
  input.style.width = "100%";
  input.autocomplete = "off";
  input.spellcheck = false;
  const actions = document.createElement("div");
  actions.className = "button-row section-spacer";
  const validate = document.createElement("button");
  validate.className = "button primary";
  text(validate, "Validate local target");
  validate.addEventListener("click", async () => {
    try { const result = await invoke("validate_target_url", { targetUrl: input.value }); toast(result.message); }
    catch (error) { toast(String(error)); }
  });
  actions.append(validate);
  const safe = document.createElement("div");
  safe.className = "safety-note";
  text(safe, "The backend accepts only 127.0.0.1, ::1, and localhost. Validation is informational; this MVP does not connect to a target.");
  form.append(label, input, actions, safe);
  const formPanel = panel("Local target scope", form, "Hard-enforced in Rust");
  const targetList = document.createElement("div");
  targetList.className = "target-card";
  const target = document.createElement("div");
  target.className = "target-address";
  text(target, "127.0.0.1 · synthetic fixture scope");
  const description = document.createElement("p");
  description.className = "muted";
  description.style.fontSize = "10px";
  text(description, "Bundled synthetic responses · no HTTP server, DNS lookup, or socket connection");
  const tag = document.createElement("span");
  tag.className = "tag";
  text(tag, "ACTIVE · LOOPBACK");
  targetList.append(target, description, tag);
  layout.append(formPanel, panel("Configured target", targetList, "One isolated sample environment"));
  content.append(layout);
}

function currentRecord() { return records().find((record) => record.id === state.selectedId) ?? records()[0] ?? null; }

function renderProxy() {
  const content = byId("page-content");
  const pauseButton = document.createElement("button");
  pauseButton.className = state.data?.paused ? "button primary" : "button";
  text(pauseButton, state.data?.paused ? "▶ Resume capture" : "Ⅱ Pause capture");
  pauseButton.addEventListener("click", async () => { await invoke("set_capture_paused", { paused: !state.data?.paused }); await refresh(); });
  const pageHeading = heading("Proxy", "Inspect generated simulator traffic. Nothing is intercepted from a real browser.", "＋  Generate demo traffic", loadDemoTraffic);
  pageHeading.append(pauseButton);
  const panelElement = document.createElement("section");
  panelElement.className = "panel";
  const toolbar = document.createElement("div");
  toolbar.className = "toolbar";
  const label = document.createElement("span");
  label.className = "tag";
  text(label, `${records().length} TRANSACTIONS`);
  const scope = document.createElement("span");
  scope.className = "inline-meta";
  text(scope, "Target: 127.0.0.1 · synthetic");
  toolbar.append(label, scope);
  const layout = document.createElement("div");
  layout.className = "traffic-layout";
  const list = document.createElement("div");
  list.className = "traffic-list";
  for (const record of records()) {
    const row = document.createElement("div");
    row.className = `traffic-row${currentRecord()?.id === record.id ? " selected" : ""}`;
    row.addEventListener("click", () => { state.selectedId = record.id; renderPage(); });
    const method = document.createElement("span");
    method.className = "method";
    text(method, record.method);
    const copy = document.createElement("div");
    copy.style.minWidth = "0";
    const path = document.createElement("strong");
    text(path, record.path);
    const meta = document.createElement("small");
    text(meta, `${record.statusCode} · ${record.findings.length} passive checks`);
    copy.append(path, meta);
    row.append(method, copy);
    list.append(row);
  }
  if (!records().length) list.append(emptyState("No traffic", "Generate demo traffic to see transactions."));
  const detail = document.createElement("div");
  detail.className = "traffic-detail";
  const record = currentRecord();
  if (record) {
    const title = document.createElement("div");
    title.className = "detail-title";
    const method = document.createElement("span");
    method.className = "method";
    text(method, record.method);
    const url = document.createElement("strong");
    text(url, record.url);
    title.append(method, url);
    const tabs = document.createElement("div");
    tabs.className = "detail-tabs";
    for (const [id, name] of [["request", "Request"], ["response", "Response"], ["findings", `Findings (${record.findings.length})`]]) {
      const tab = document.createElement("button");
      tab.className = `detail-tab${state.detailTab === id ? " active" : ""}`;
      text(tab, name);
      tab.addEventListener("click", () => { state.detailTab = id; renderPage(); });
      tabs.append(tab);
    }
    const view = document.createElement("pre");
    view.className = "detail-code";
    if (state.detailTab === "request") {
      const interesting = document.createElement("button");
      interesting.className = "button";
      interesting.style.marginBottom = "8px";
      text(interesting, record.interesting ? "★ Interesting" : "☆ Mark interesting");
      interesting.addEventListener("click", async () => {
        await invoke("toggle_interesting", { id: record.id });
        await refresh();
      });
      detail.append(title, tabs, interesting);
    } else detail.append(title, tabs);
    if (state.detailTab === "request") text(view, `${record.method} ${record.path} HTTP/1.1\nHost: ${record.host}\n${Object.entries(record.requestHeaders).map(([key, value]) => `${key}: ${value}`).join("\n")}\n\n${record.requestBody || "(empty body)"}`);
    else if (state.detailTab === "response") text(view, `HTTP/1.1 ${record.statusCode}\n${Object.entries(record.responseHeaders).map(([key, value]) => `${key}: ${value}`).join("\n")}\n\n${record.responseBody}`);
    else {
      view.replaceChildren();
      record.findings.forEach((finding) => {
        const row = findingItem(finding);
        row.style.marginBottom = "10px";
        view.append(row);
      });
      if (!record.findings.length) view.append(emptyState("No findings", "No configured safe checks were triggered."));
    }
    detail.append(view);
  } else detail.append(emptyState("Select a transaction", "Generated requests appear here."));
  layout.append(list, detail);
  panelElement.append(toolbar, layout);
  content.replaceChildren(pageHeading, panelElement);
}

function renderScanner() {
  const content = byId("page-content");
  const button = document.createElement("button");
  button.className = "button primary";
  text(button, "↻ Recheck captured responses");
  button.addEventListener("click", async () => {
    try {
      await invoke("recheck_passive_findings");
      await refresh();
      toast("Passive checks rerun against local demo responses.");
    } catch (error) { toast(String(error)); }
  });
  const pageHeading = heading("Scanner", "Passive analysis of synthetic responses. No crawling, payloads, or external requests.", null);
  pageHeading.append(button);
  const intro = document.createElement("div");
  intro.className = "safety-note";
  text(intro, "This view reports only observed response header and cookie-attribute gaps. It does not attempt to prove exploitability or probe a target.");
  const results = document.createElement("div");
  results.className = "check-list";
  for (const finding of findings()) {
    const row = document.createElement("div");
    row.className = "check-row";
    const symbol = document.createElement("span");
    symbol.className = "check-symbol";
    text(symbol, "!");
    const copy = document.createElement("div");
    const title = document.createElement("strong");
    text(title, finding.title);
    const description = document.createElement("p");
    text(description, `${finding.path} · ${finding.severity} · ${finding.description}`);
    const link = document.createElement("button");
    link.className = "text-link";
    text(link, "View source request");
    link.addEventListener("click", () => { state.selectedId = finding.id; state.detailTab = "findings"; navigate("proxy"); });
    copy.append(title, description, link);
    row.append(symbol, copy);
    results.append(row);
  }
  if (!findings().length) results.append(emptyState("No passive findings", "Load demo traffic to analyze its synthetic responses."));
  content.replaceChildren(pageHeading, intro, panel("Captured response checks", results, `${findings().length} observations · local fixtures only`));
}

function renderRepeater() {
  const content = byId("page-content");
  const record = currentRecord();
  const pageHeading = heading("Repeater", "Edit a local fixture and simulate replay without sending a network request.", "↻ Simulate replay", simulateReplay);
  const panelElement = document.createElement("section");
  panelElement.className = "panel";
  const toolbar = document.createElement("div");
  toolbar.className = "toolbar";
  const disclaimer = document.createElement("span");
  disclaimer.className = "tag";
  text(disclaimer, "SIMULATION ONLY");
  toolbar.append(disclaimer);
  const layout = document.createElement("div");
  layout.className = "traffic-layout";
  const list = document.createElement("div");
  list.className = "traffic-list";
  records().forEach((item) => {
    const button = document.createElement("button");
    button.className = "traffic-row";
    button.style.width = "100%";
    button.style.textAlign = "left";
    const method = document.createElement("span");
    method.className = "method";
    text(method, item.method);
    const path = document.createElement("strong");
    text(path, item.path);
    button.append(method, path);
    button.addEventListener("click", () => { state.selectedId = item.id; renderPage(); });
    list.append(button);
  });
  const editorPane = document.createElement("div");
  editorPane.className = "traffic-detail";
  if (record) {
    const methodLabel = document.createElement("label");
    methodLabel.className = "field-label";
    methodLabel.htmlFor = "request-method";
    text(methodLabel, "METHOD");
    const methodSelect = document.createElement("select");
    methodSelect.id = "request-method";
    methodSelect.className = "select";
    ["GET", "POST", "PUT", "PATCH", "DELETE"].forEach((method) => {
      const option = document.createElement("option");
      option.value = method;
      text(option, method);
      option.selected = method === record.method;
      methodSelect.append(option);
    });
    const urlLabel = document.createElement("label");
    urlLabel.className = "field-label section-spacer";
    urlLabel.htmlFor = "request-url";
    text(urlLabel, "LOCAL URL");
    const urlInput = document.createElement("input");
    urlInput.id = "request-url";
    urlInput.className = "input";
    urlInput.style.width = "100%";
    urlInput.value = record.url;
    const bodyLabel = document.createElement("label");
    bodyLabel.className = "field-label section-spacer";
    bodyLabel.htmlFor = "request-body";
    text(bodyLabel, "REQUEST BODY");
    const bodyInput = document.createElement("textarea");
    bodyInput.id = "request-body";
    bodyInput.className = "editor";
    bodyInput.value = record.requestBody;
    const save = document.createElement("button");
    save.className = "button";
    save.style.marginTop = "9px";
    text(save, "Save edited request");
    save.addEventListener("click", async () => {
      try {
        state.selectedId = await invoke("edit_request", { id: record.id, method: methodSelect.value, targetUrl: urlInput.value, requestBody: bodyInput.value });
        await refresh();
        toast("Request updated locally.");
      } catch (error) { toast(String(error)); }
    });
    const note = document.createElement("div");
    note.className = "safety-note";
    text(note, "Editing and replay update local fixture history only. The backend validates the URL as loopback before accepting changes.");
    editorPane.append(methodLabel, methodSelect, urlLabel, urlInput, bodyLabel, bodyInput, save, note);
  } else editorPane.append(emptyState("No captured request", "Load demo traffic before using the repeater."));
  layout.append(list, editorPane);
  panelElement.append(toolbar, layout);
  content.replaceChildren(pageHeading, panelElement);
}

function renderDecoder() {
  const content = byId("page-content");
  const modeRow = document.createElement("div");
  modeRow.className = "mode-row";
  for (const mode of ["base64", "url"]) {
    const button = document.createElement("button");
    button.className = `mode-button${state.decodeMode === mode ? " active" : ""}`;
    text(button, mode === "base64" ? "Base64" : "URL");
    button.addEventListener("click", () => { state.decodeMode = mode; renderPage(); });
    modeRow.append(button);
  }
  const left = document.createElement("div");
  const inputLabel = document.createElement("label");
  inputLabel.className = "field-label";
  inputLabel.htmlFor = "decode-input";
  text(inputLabel, "INPUT");
  const input = document.createElement("textarea");
  input.id = "decode-input";
  input.className = "editor";
  input.placeholder = state.decodeMode === "base64" ? "Paste text to encode, or Base64 to decode…" : "Paste text to URL encode, or a URL component to decode…";
  const actionRow = document.createElement("div");
  actionRow.className = "button-row section-spacer";
  const encode = document.createElement("button");
  encode.className = "button";
  text(encode, "Encode");
  const decode = document.createElement("button");
  decode.className = "button primary";
  text(decode, "Decode");
  const output = document.createElement("textarea");
  output.id = "decode-output";
  output.className = "editor section-spacer";
  output.readOnly = true;
  output.placeholder = "Result";
  encode.addEventListener("click", () => { try { output.value = state.decodeMode === "base64" ? btoa(unescape(encodeURIComponent(input.value))) : encodeURIComponent(input.value); } catch { toast("Input could not be encoded."); } });
  decode.addEventListener("click", () => { try { output.value = state.decodeMode === "base64" ? decodeURIComponent(escape(atob(input.value.trim()))) : decodeURIComponent(input.value); } catch { toast("Input is not valid for this decoder."); } });
  actionRow.append(encode, decode);
  left.append(modeRow, inputLabel, input, actionRow, output);
  const right = document.createElement("div");
  const aLabel = document.createElement("label");
  aLabel.className = "field-label";
  aLabel.htmlFor = "compare-a";
  text(aLabel, "COMPARE A");
  const a = document.createElement("textarea");
  a.id = "compare-a";
  a.className = "editor";
  a.placeholder = "First value…";
  const bLabel = document.createElement("label");
  bLabel.className = "field-label section-spacer";
  bLabel.htmlFor = "compare-b";
  text(bLabel, "COMPARE B");
  const b = document.createElement("textarea");
  b.id = "compare-b";
  b.className = "editor";
  b.placeholder = "Second value…";
  const compareButton = document.createElement("button");
  compareButton.className = "button primary section-spacer";
  text(compareButton, "Compare text");
  const result = document.createElement("pre");
  result.className = "detail-code section-spacer";
  result.style.minHeight = "100px";
  result.textContent = "Difference summary appears here.";
  compareButton.addEventListener("click", () => {
    const leftLines = a.value.split(/\r?\n/);
    const rightLines = b.value.split(/\r?\n/);
    const max = Math.max(leftLines.length, rightLines.length);
    const lines = [];
    for (let i = 0; i < max; i += 1) {
      if (leftLines[i] === rightLines[i]) lines.push(`  ${leftLines[i] ?? ""}`);
      else {
        if (leftLines[i] !== undefined) lines.push(`- ${leftLines[i]}`);
        if (rightLines[i] !== undefined) lines.push(`+ ${rightLines[i]}`);
      }
    }
    result.textContent = lines.join("\n") || "(empty values)";
  });
  right.append(aLabel, a, bLabel, b, compareButton, result);
  const layout = document.createElement("div");
  layout.className = "decoder-layout";
  layout.append(panel("Encode / decode", left), panel("Text comparison", right));
  content.replaceChildren(heading("Decoder / Compare", "Transform selected text and inspect line-by-line differences. Data stays in this window."), layout);
}

function renderHistory() {
  const content = byId("page-content");
  const body = document.createElement("div");
  const table = document.createElement("table");
  table.className = "traffic-table";
  const thead = document.createElement("thead");
  const headRow = document.createElement("tr");
  ["METHOD", "PATH", "SOURCE", "FINDINGS", "STATUS", "MARK"].forEach((label) => {
    const th = document.createElement("th");
    text(th, label);
    headRow.append(th);
  });
  thead.append(headRow);
  const tbody = document.createElement("tbody");
  for (const record of [...records()].reverse()) {
    const row = document.createElement("tr");
    row.addEventListener("click", () => { state.selectedId = record.id; navigate("proxy"); });
    for (const value of [record.method, record.path, record.source, record.findings.length, record.statusCode]) {
      const td = document.createElement("td");
      text(td, value);
      row.append(td);
    }
    const interesting = document.createElement("td");
    const mark = document.createElement("button");
    mark.className = "button";
    text(mark, record.interesting ? "★" : "☆");
    mark.title = record.interesting ? "Remove interesting mark" : "Mark interesting";
    mark.addEventListener("click", async (event) => {
      event.stopPropagation();
      await invoke("toggle_interesting", { id: record.id });
      await refresh();
    });
    interesting.append(mark);
    row.append(interesting);
    tbody.append(row);
  }
  table.append(thead, tbody);
  body.append(table);
  if (!records().length) body.append(emptyState("History is empty", "Generated fixture requests will appear here for this app session."));
  content.replaceChildren(heading("History", "In-memory request history for the current app session.", "＋  Load demo traffic", loadDemoTraffic), panel("Session history", body, `${records().length} local transactions`));
}

function renderInteractions() {
  const content = byId("page-content");
  const create = document.createElement("button");
  create.className = "button primary";
  text(create, "＋ Generate local token");
  create.addEventListener("click", async () => {
    try {
      const token = await invoke("create_interaction_token");
      await refresh();
      toast(`Generated ${token}. This token is local-only.`);
    } catch (error) { toast(String(error)); }
  });
  const pageHeading = heading("Interactions", "Simulate blind callback events inside this app. No external callbacks, DNS, or HTTP traffic.", null);
  pageHeading.append(create);
  const body = document.createElement("div");
  body.className = "check-list";
  const interactions = state.data?.interactions ?? [];
  for (const interaction of interactions) {
    const row = document.createElement("div");
    row.className = "check-row";
    const symbol = document.createElement("span");
    symbol.className = "check-symbol";
    text(symbol, interaction.observed ? "✓" : "○");
    const copy = document.createElement("div");
    const token = document.createElement("strong");
    token.className = "mono";
    text(token, interaction.token);
    const description = document.createElement("p");
    text(description, interaction.observed ? "Simulated callback event recorded locally." : "Waiting for a local simulation event.");
    copy.append(token, description);
    const simulate = document.createElement("button");
    simulate.className = interaction.observed ? "button" : "button subtle";
    simulate.disabled = interaction.observed;
    text(simulate, interaction.observed ? "Simulated" : "Simulate event");
    simulate.addEventListener("click", async () => {
      try {
        await invoke("simulate_interaction", { token: interaction.token });
        await refresh();
        toast("Local callback simulation recorded; no network request was sent.");
      } catch (error) { toast(String(error)); }
    });
    row.append(symbol, copy, simulate);
    body.append(row);
  }
  if (!interactions.length) body.append(emptyState("No local tokens yet", "Generate a synthetic token, then simulate an event to test this view."));
  const note = document.createElement("div");
  note.className = "safety-note";
  text(note, "These tokens are labels in in-memory app state, not network listeners or callback URLs. This tool cannot receive external interactions.");
  content.replaceChildren(pageHeading, note, panel("Local interaction simulator", body, `${interactions.length} synthetic tokens`));
}

function renderBrowser() {
  const content = byId("page-content");
  const browser = document.createElement("section");
  browser.className = "panel";
  const frame = document.createElement("div");
  frame.className = "browser-frame";
  const bar = document.createElement("div");
  bar.className = "browser-bar";
  const dots = document.createElement("span");
  dots.className = "browser-dots";
  text(dots, "● ● ●");
  const address = document.createElement("div");
  address.className = "browser-address";
  text(address, "sentinel://demo.local — bundled mock page");
  const disabled = document.createElement("span");
  disabled.className = "disabled-pill";
  text(disabled, "OFFLINE DEMO");
  bar.append(dots, address, disabled);
  const mock = document.createElement("div");
  mock.className = "mock-site";
  const badge = document.createElement("span");
  badge.className = "tag";
  text(badge, "SYNTHETIC SITE");
  const h2 = document.createElement("h2");
  text(h2, "Welcome to the local demo");
  const p = document.createElement("p");
  text(p, "This bundled sample page is a visual fixture, not a general-purpose browser. It cannot navigate to the public internet.");
  const card = document.createElement("div");
  card.className = "mock-site-card";
  const cardTitle = document.createElement("strong");
  text(cardTitle, "Demo account");
  const cardText = document.createElement("p");
  text(cardText, "Requests shown in the Proxy view are generated sample data. No credentials are used or collected.");
  card.append(cardTitle, cardText);
  const actions = document.createElement("div");
  actions.className = "button-row section-spacer";
  const load = document.createElement("button");
  load.className = "button primary";
  text(load, "Generate sample requests");
  load.addEventListener("click", loadDemoTraffic);
  actions.append(load);
  mock.append(badge, h2, p, card, actions);
  frame.append(bar, mock);
  browser.append(frame);
  content.replaceChildren(heading("Browser", "A bundled offline demo page; arbitrary URL navigation is not implemented."), browser);
}

function renderSettings() {
  const content = byId("page-content");
  const body = document.createElement("div");
  const list = document.createElement("div");
  list.className = "feature-list";
  const settings = [
    ["Appearance", "Light and dark themes use the requested blue/neutral dashboard palette."],
    ["Scope guard", "Rust validates target URLs against loopback IPs and localhost."],
    ["Storage", "Traffic history is held in memory and cleared when the app exits."],
    ["Interaction simulator", "Synthetic callback events can be recorded locally; the app has no external listener."],
    ["Disabled", "TLS/HTTP2 interception, WebSockets, authenticated scans, extensions, and external OAST are not implemented."],
  ];
  for (const [title, description] of settings) {
    const row = document.createElement("div");
    row.className = "check-row";
    const mark = document.createElement("span");
    mark.className = "check-symbol";
    text(mark, "•");
    const copy = document.createElement("div");
    const headingNode = document.createElement("strong");
    text(headingNode, title);
    const detail = document.createElement("p");
    text(detail, description);
    copy.append(headingNode, detail);
    row.append(mark, copy);
    list.append(row);
  }
  const theme = document.createElement("button");
  theme.className = "button";
  text(theme, "Toggle theme");
  theme.addEventListener("click", toggleTheme);
  body.append(list, theme);
  content.replaceChildren(heading("Settings", "App behavior and explicit implementation boundaries."), panel("Workbench configuration", body));
}

function renderPage() {
  if (state.page === "dashboard") renderDashboard();
  else if (state.page === "targets") renderTargets();
  else if (state.page === "proxy") renderProxy();
  else if (state.page === "scanner") renderScanner();
  else if (state.page === "repeater") renderRepeater();
  else if (state.page === "decoder") renderDecoder();
  else if (state.page === "interactions") renderInteractions();
  else if (state.page === "history") renderHistory();
  else if (state.page === "browser") renderBrowser();
  else renderSettings();
}

async function refresh() {
  state.data = await invoke("get_workbench_state");
  if (state.selectedId && !records().some((record) => record.id === state.selectedId)) state.selectedId = null;
  renderPage();
}

async function loadDemoTraffic() {
  try {
    const id = await invoke("load_demo_traffic");
    state.selectedId = id;
    await refresh();
    toast("Synthetic demo transactions loaded.");
  } catch (error) { toast(String(error)); }
}

async function simulateReplay() {
  const record = currentRecord();
  if (!record) { toast("Load demo traffic before replaying."); return; }
  const method = document.getElementById("request-method")?.value ?? record.method;
  const targetUrl = document.getElementById("request-url")?.value ?? record.url;
  const requestBody = document.getElementById("request-body")?.value ?? record.requestBody;
  try {
    state.selectedId = await invoke("simulate_replay", { id: record.id, method, targetUrl, requestBody });
    await refresh();
    toast("Replay simulated locally — no network request was sent.");
  } catch (error) { toast(String(error)); }
}

function toggleTheme() {
  const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
  document.documentElement.dataset.theme = next;
  localStorage.setItem("sentinel-theme", next);
}

async function start() {
  makeNavigation();
  document.querySelectorAll(".nav-link[data-page]").forEach((button) => button.addEventListener("click", () => navigate(button.dataset.page)));
  byId("theme-toggle").addEventListener("click", toggleTheme);
  document.documentElement.dataset.theme = localStorage.getItem("sentinel-theme") ?? "light";
  try { await refresh(); }
  catch (error) {
    byId("page-content").replaceChildren(emptyState("Desktop backend unavailable", String(error)));
  }
}

start();
