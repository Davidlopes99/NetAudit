import assert from "node:assert/strict";
import { test } from "node:test";
import { examples } from "../docs/examples.mjs";
import { MAX_BYTES, parseReport, selectHosts, summarize } from "../docs/report.mjs";

test("reads CLI-formatted examples and derives exact counts", () => {
  const [web, mixed] = examples.map(({ text }) => parseReport(text));
  assert.deepEqual(web.tested, [21, 22, 23, 80, 443, 3306, 8080]);
  assert.deepEqual(summarize(web.hosts), {
    hosts: 6, responded: 5, open: 6, risk: { High: 0, Medium: 1, Low: 3, Undefined: 1 },
    ports: new Map([[443, 3], [80, 1], [22, 1], [8080, 1]])
  });
  assert.equal(summarize(mixed.hosts).risk.High, 2);
  assert.deepEqual(selectHosts(mixed.hosts, { query: " ssh ", status: "Responded", risk: "Medium" })
    .map(({ address }) => address), ["198.51.100.12"]);
  assert.equal(selectHosts(web.hosts, { risk: "Low", status: "No response" }).length, 0);
});

test("supports CRLF and UTF-8 BOM", () => {
  const src = examples[0].text;
  assert.deepEqual(parseReport("\uFEFF" + src.replaceAll("\n", "\r\n")), parseReport(src));
});

test("rejects malformed, inconsistent or oversized input", () => {
  const src = examples[0].text;
  for (const bad of ["not a report", "x".repeat(MAX_BYTES + 1),
    src.replace("Hosts ativos: 5", "Hosts ativos: 4"),
    src.replace("192.0.2.11\nStatus:", "192.0.2.10\nStatus:"),
    src.replace("443/tcp", "99999/tcp"),
    src.replace("Risco: Baixo", "Risco: Surprise"),
    src.replace("Quantidade de hosts: 6", "Quantidade de hosts: 9999")]) {
    assert.throws(() => parseReport(bad), Error);
  }
});

test("keeps imported labels as literal data", () => {
  const raw = examples[0].text.replace("HTTPS", "<img src=x onerror=alert(1)>");
  assert.equal(parseReport(raw).hosts[0].ports[0].label, "<img src=x onerror=alert(1)>");
});
