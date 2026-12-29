// Run Fortress's shipped client-integrity collector (argv[2] = path to the JS) in REAL headless Chromium with a
// stubbed XMLHttpRequest, and print the JSON blob the collector would POST. Used by tests/test_client_integrity.py
// to prove the shipped script produces an automation-scoring blob in a real browser. Node + playwright only.
const fs = require("fs");
const { chromium } = require("playwright");

(async () => {
  const js = fs.readFileSync(process.argv[2], "utf8");
  const browser = await chromium.launch();
  try {
    const page = await (await browser.newContext()).newPage();
    await page.setContent("<!doctype html><html><body></body></html>");
    // install an XHR stub and run the collector in the same context; capture what it would have POSTed
    const payload = await page.evaluate((src) => {
      let captured = null;
      function Stub() {}
      Stub.prototype.open = function () {};
      Stub.prototype.setRequestHeader = function () {};
      Stub.prototype.send = function (body) { captured = body; };
      window.XMLHttpRequest = Stub;
      // eslint-disable-next-line no-eval
      (0, eval)(src);
      return captured;
    }, js);
    process.stdout.write(payload || "");
  } finally {
    await browser.close();
  }
})().catch((e) => { process.stderr.write(String(e)); process.exit(1); });
