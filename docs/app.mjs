import { examples } from "./examples.mjs";
import { MAX_BYTES, parseReport, selectHosts, summarize } from "./report.mjs";

const byId = (id) => document.getElementById(id);
const node = (tag, text, className) => {
  const element = document.createElement(tag);
  if (text !== undefined) element.textContent = text;
  if (className) element.className = className;
  return element;
};
const examplesParsed = examples.map(({ title, text }) => ({ title, report: parseReport(text) }));
const pageSize = 12;
let current;
let filtered = [];
let page = 0;
let importRequest = 0;

function drawBars(container, rows, total) {
  const items = rows.map(([label, count]) => {
    const item = node("div", undefined, "bar-row");
    const meter = node("meter");
    meter.max = Math.max(total, 1);
    meter.value = count;
    meter.setAttribute("aria-hidden", "true");
    item.append(node("span", label), meter, node("strong", String(count)));
    return item;
  });
  container.replaceChildren(...(items.length ? items : [node("p", "No open ports recorded.", "muted")]));
}

function showReport(source) {
  current = source;
  for (const id of ["query", "status", "risk"]) byId(id).value = "";
  page = 0;
  const { report, title, fictional } = current;
  const { hosts, start, end, tested, timeout } = report;
  const totals = summarize(hosts);
  byId("report-title").textContent = title;
  byId("origin").textContent = fictional ? "Fictional report" : "Local file";
  byId("metadata").textContent = [start === end ? start : start + " – " + end,
    tested.length + " tested TCP ports per host", timeout + " s timeout"].join(" · ");
  const metrics = [["Hosts tested", totals.hosts], ["Responded", totals.responded],
    ["No response", totals.hosts - totals.responded], ["Open port observations", totals.open]];
  byId("metrics").replaceChildren(...metrics.map(([label, value]) => {
    const card = node("div", undefined, "metric");
    card.append(node("span", label), node("strong", String(value)));
    return card;
  }));
  drawBars(byId("risk-chart"), Object.entries(totals.risk), totals.responded);
  const ports = [...totals.ports].sort(([a, numA], [b, numB]) => numB - numA || a - b).slice(0, 6);
  drawBars(byId("port-chart"), ports.map(([port, count]) => [port + "/tcp", count]), totals.hosts);
  showHosts();
}

function hostCard(host) {
  const details = node("details", undefined, "host");
  const summary = node("summary");
  summary.append(node("strong", host.address), node("span", host.status),
    node("span", host.risk ?? "Unclassified", "tag " + (host.risk ?? "").toLowerCase()));
  const body = node("div", undefined, "host-body");
  body.append(node("h3", "Open ports"));
  if (host.ports.length) {
    const list = node("ul");
    for (const { port, label } of host.ports) list.append(node("li", port + "/tcp · " + label));
    body.append(list);
  } else {
    body.append(node("p", "No open ports recorded."));
  }
  if (host.reasons.length) {
    body.append(node("h3", "Rule details from the CLI"));
    const list = node("ul");
    list.lang = "pt-BR";
    for (const reason of host.reasons) list.append(node("li", reason));
    body.append(list);
  }
  details.append(summary, body);
  return details;
}

function showHosts() {
  filtered = selectHosts(current.report.hosts, {
    query: byId("query").value, status: byId("status").value, risk: byId("risk").value
  });
  const first = page * pageSize;
  const end = Math.min(first + pageSize, filtered.length);
  byId("count").textContent = filtered.length ? (first + 1) + "–" + end + " of " + filtered.length + " matching hosts" : "No matching hosts";
  byId("previous").disabled = page === 0;
  byId("next").disabled = end === filtered.length;
  byId("export").disabled = !filtered.length;
  byId("records").replaceChildren(...filtered.slice(first, end).map(hostCard));
}

for (const [index, example] of examplesParsed.entries()) {
  const option = node("option", example.title);
  option.value = String(index);
  byId("example").append(option);
}
byId("example").addEventListener("change", () => {
  importRequest++;
  const { value } = byId("example");
  if (!value) return;
  byId("notice").textContent = "";
  showReport({ ...examplesParsed[Number(value)], fictional: true });
});
byId("file").addEventListener("change", async (event) => {
  const input = event.currentTarget;
  const [file] = input.files;
  const request = ++importRequest;
  input.value = "";
  if (!file) return;
  try {
    if (file.size > MAX_BYTES) throw new Error("File exceeds 1 MiB.");
    const report = parseReport(await file.text());
    if (request !== importRequest) return;
    byId("example").selectedIndex = -1;
    showReport({ report, title: file.name, fictional: false });
    byId("notice").textContent = "Report loaded locally.";
  } catch (error) {
    if (request === importRequest) byId("notice").textContent = error.message;
  }
});
for (const id of ["query", "status", "risk"]) byId(id).addEventListener("input", () => {
  page = 0;
  showHosts();
});
for (const [id, change] of [["previous", -1], ["next", 1]]) byId(id).addEventListener("click", () => {
  page += change;
  showHosts();
  if (byId(id).disabled) byId(change === 1 ? "previous" : "next").focus();
});
byId("export").addEventListener("click", () => {
  const { start, end, timeout, tested } = current.report;
  const data = JSON.stringify({
    version: 1, source: current.fictional ? "fictional" : "local",
    report: { start, end, timeout, tested }, hosts: filtered
  }, null, 2);
  const url = URL.createObjectURL(new Blob([data], { type: "application/json" }));
  const link = node("a");
  link.href = url;
  link.download = "netaudit-selection.json";
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});

for (const { title, report } of examplesParsed) {
  const totals = summarize(report.hosts);
  const card = node("section");
  card.append(node("h3", title), node("p", totals.responded + "/" + totals.hosts + " responding · " +
    totals.open + " open port observations · " + totals.risk.High + " high labels"));
  byId("comparison").append(card);
}
showReport({ ...examplesParsed[0], fictional: true });
