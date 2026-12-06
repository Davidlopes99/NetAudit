import assert from "node:assert/strict";
import http from "node:http";
import { execFileSync } from "node:child_process";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { chromium } from "playwright";
import { examples } from "../docs/examples.mjs";

const assets = new Map([
  ["/", ["index.html", "text/html"]], ["/style.css", ["style.css", "text/css"]],
  ["/icon.png", ["icon.png", "image/png"]],
  ...["app.mjs", "report.mjs", "examples.mjs"].map((file) => ["/" + file, [file, "text/javascript"]])
]);

test("report viewer across desktop, touch, keyboard, import and export", { timeout: 40000 }, async (t) => {
  let url = process.env.NETAUDIT_URL;
  if (!url) {
    const server = http.createServer(async (request, response) => {
      const asset = assets.get(request.url);
      if (!asset) return response.writeHead(404).end();
      const [file, type] = asset;
      try {
        response.writeHead(200, { "Content-Type": type + "; charset=utf-8" })
          .end(await readFile(new URL("../docs/" + file, import.meta.url)));
      } catch {
        response.end();
      }
    });
    await new Promise((resolve, reject) => server.once("error", reject).listen(0, "127.0.0.1", resolve));
    t.after(() => new Promise((resolve) => server.close(resolve)));
    url = "http://127.0.0.1:" + server.address().port + "/";
  }
  const browser = await chromium.launch({ channel: process.env.NETAUDIT_BROWSER || undefined });
  t.after(() => browser.close());
  const errors = [];
  const outside = [];
  function watch(page) {
    page.on("pageerror", (error) => errors.push(error.message));
    page.on("console", (message) => {
      if (message.type() === "error") errors.push(message.text());
    });
    page.on("request", (request) => {
      if (new URL(request.url()).origin !== new URL(url).origin) outside.push(request.url());
    });
  }
  const page = await browser.newPage({ viewport: { width: 1280, height: 900 }, colorScheme: "light", locale: "en-US" });
  watch(page);
  await page.goto(url);
  await page.getByRole("heading", { name: "Web subnet", exact: true }).waitFor();
  assert.match(await page.locator("#origin").textContent(), /Fictional/);
  await page.keyboard.press("Tab");
  assert.match(await page.locator(":focus").textContent(), /Skip to report/);
  await page.keyboard.press("Enter");
  assert.equal(await page.locator(":focus").getAttribute("id"), "main");
  const host = page.locator(".host summary").first();
  await host.focus();
  await page.keyboard.press("Enter");
  assert.match(await page.locator(".host[open]").textContent(), /443\/tcp/);

  await page.locator("#example").selectOption("1");
  await page.getByText("Compare the fictional examples").click();
  assert.match(await page.locator("#comparison").textContent(), /2 high labels/);
  await page.locator("#query").fill("sSh");
  await page.locator("#status").selectOption("Responded");
  await page.locator("#risk").selectOption("Medium");
  assert.equal(await page.locator(".host").count(), 1);
  assert.match(await page.locator(".host summary").textContent(), /198\.51\.100\.12/);
  const downloadPromise = page.waitForEvent("download");
  await page.getByRole("button", { name: "Download filtered JSON" }).click();
  const download = await downloadPromise;
  const exported = JSON.parse(await readFile(await download.path(), "utf8"));
  assert.equal(exported.source, "fictional");
  assert.deepEqual(exported.hosts.map(({ address }) => address), ["198.51.100.12"]);
  await page.locator("#query").fill("no-match");
  assert.equal(await page.locator("#count").textContent(), "No matching hosts");
  assert.equal(await page.locator("#export").isDisabled(), true);

  const injection = examples[0].text.replace("HTTPS", "<img src=x onerror=alert(1)>");
  await page.locator("#file").setInputFiles({ name: "local.txt", mimeType: "text/plain", buffer: Buffer.from(injection) });
  await page.getByRole("heading", { name: "local.txt" }).waitFor();
  await page.locator(".host summary").first().click();
  assert.match(await page.locator(".host[open]").textContent(), /<img src=x/);
  assert.equal(await page.locator(".host img").count(), 0);
  await page.locator("#file").setInputFiles({ name: "invalid.txt", mimeType: "text/plain", buffer: Buffer.from("invalid") });
  await page.getByText("Choose a NetAudit text report.").waitFor();
  assert.equal(await page.locator("#report-title").textContent(), "local.txt");

  const generated = execFileSync(process.env.NETAUDIT_PYTHON ?? "python", ["-c", [
    "from unittest.mock import patch",
    "from NetAudit import gerar_ips, gerar_relatorio",
    "import contextlib, io, sys",
    "ips = gerar_ips('203.0.113.1', '203.0.113.25')",
    "with patch('NetAudit.varrer_host', return_value={443: 'Aberta'}), contextlib.redirect_stdout(io.StringIO()):",
    "    report = gerar_relatorio(ips, [443], 1.0)",
    "sys.stdout.buffer.write(report.encode('utf-8'))"
  ].join("\n")]);
  await page.locator("#file").setInputFiles({ name: "python-report.txt", mimeType: "text/plain", buffer: generated });
  await page.getByRole("heading", { name: "python-report.txt" }).waitFor();
  assert.equal(await page.locator("#count").textContent(), "1–12 of 25 matching hosts");
  await page.locator("#next").click();
  await page.locator("#next").click();
  assert.equal(await page.locator("#count").textContent(), "25–25 of 25 matching hosts");
  assert.match(await page.locator(".host summary").textContent(), /203\.0\.113\.25/);
  await page.locator("#previous").click();
  assert.equal(await page.locator("#count").textContent(), "13–24 of 25 matching hosts");

  if (process.env.NETAUDIT_LOOPBACK_REPORT) {
    await page.locator("#file").setInputFiles(process.env.NETAUDIT_LOOPBACK_REPORT);
    await page.getByRole("heading", { name: "loopback.txt" }).waitFor();
    assert.equal(await page.locator(".host").count(), 1);
    assert.match(await page.locator(".host summary").textContent(), /127\.0\.0\.1Responded/);
    await page.locator(".host summary").first().click();
    assert.match(await page.locator(".host[open] li").first().textContent(), /\d+\/tcp/);
  }
  await page.locator("#example").selectOption("0");
  if (process.env.NETAUDIT_CAPTURE_DIR) {
    await page.locator(".host summary").first().click();
    await page.screenshot({ path: process.env.NETAUDIT_CAPTURE_DIR + "/viewer-desktop.png", fullPage: true });
  }
  const mobile = await browser.newPage({ viewport: { width: 390, height: 844 }, colorScheme: "dark", locale: "en-US", isMobile: true, hasTouch: true });
  watch(mobile);
  await mobile.goto(url);
  await mobile.getByRole("heading", { name: "Web subnet", exact: true }).waitFor();
  await mobile.locator(".host summary").first().tap();
  assert.equal(await mobile.locator(".host[open]").count(), 1);
  if (process.env.NETAUDIT_CAPTURE_DIR) {
    await mobile.screenshot({ path: process.env.NETAUDIT_CAPTURE_DIR + "/viewer-mobile.png", fullPage: true });
    if (process.env.NETAUDIT_CONSOLE_TEXT) {
      const terminal = await browser.newPage({ viewport: { width: 1100, height: 800 } });
      await terminal.setContent('<style>body{background:#142f2c;color:#e7f7ef;margin:0;padding:28px}pre{font:16px/1.5 monospace;white-space:pre-wrap}</style><pre></pre>');
      const stdout = await readFile(process.env.NETAUDIT_CONSOLE_TEXT, "utf8");
      await terminal.locator("pre").evaluate((element, text) => { element.textContent = text; }, stdout);
      await terminal.screenshot({ path: process.env.NETAUDIT_CAPTURE_DIR + "/cli-loopback.png", fullPage: true });
    }
  }
  for (const width of [320, 390, 768, 1280, 1920]) {
    await page.setViewportSize({ width, height: 900 });
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true, "no horizontal overflow at " + width);
  }
  assert.deepEqual(errors, []);
  assert.deepEqual(outside, []);
});
