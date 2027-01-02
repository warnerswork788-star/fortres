// Headless-Chromium smoke for the ops dashboard: serve the page + a CORS-enabled mock admin API, drive the UI,
// assert it renders live admin data. Run: node scripts/dashboard_smoke.js
const http = require('http');
const fs = require('fs');
const path = require('path');
const { chromium } = require('playwright');

const PAGE = fs.readFileSync(path.join(__dirname, '..', 'fortress', 'ui', 'dashboard.html'));

function mockAdmin() {
  return http.createServer((req, res) => {
    const cors = {'Access-Control-Allow-Origin':'*','Access-Control-Allow-Headers':'authorization,content-type'};
    if (req.method === 'OPTIONS') { res.writeHead(204, cors); return res.end(); }
    let body = {};
    if (req.url.includes('/admin/selfcheck')) body = {ok:true, components:{policy:'on', gateway:'on', store:'ok'}};
    else if (req.url.includes('/admin/attest')) body = {controls:{sso_oidc:true, mfa_totp:false, audit_hash_chain:true}, audit:{chain_intact:true, events_total:1234}};
    else if (req.url.includes('/admin/billing')) body = {billing:{acme:{cost:12.5}, globex:{cost:0}}};
    res.writeHead(200, {...cors, 'Content-Type':'application/json'});
    res.end(JSON.stringify(body));
  });
}
function pageServer() {
  return http.createServer((req, res) => { res.writeHead(200, {'Content-Type':'text/html'}); res.end(PAGE); });
}

(async () => {
  const admin = mockAdmin(); await new Promise(r => admin.listen(0, r));
  const pages = pageServer(); await new Promise(r => pages.listen(0, r));
  const adminURL = 'http://127.0.0.1:' + admin.address().port;
  const pageURL  = 'http://127.0.0.1:' + pages.address().port + '/';
  const browser = await chromium.launch({ args: ['--no-sandbox'] });
  const ctx = await browser.newContext({ deviceScaleFactor: 2 });
  let ok = false, detail = '';
  try {
    const p = await ctx.newPage();
    await p.goto(pageURL, { waitUntil: 'load' });
    await p.fill('#base', adminURL);
    await p.fill('#token', 'admintok');
    await p.click('#load');
    await p.waitForSelector('#out:not([hidden])', { timeout: 8000 });
    await p.waitForFunction(() => document.getElementById('controls').textContent.includes('on'), { timeout: 8000 });
    const health = await p.textContent('#health');
    const controls = await p.textContent('#controls');
    const audit = await p.textContent('#audit');
    const billing = await p.textContent('#billing');
    await p.screenshot({ path: '/tmp/claude-0/dashboard.png', fullPage: true });
    detail = JSON.stringify({health: health.slice(0,40), audit: audit.slice(0,40)});
    ok = health.includes('healthy') && controls.includes('sso_oidc') && audit.includes('1234')
         && audit.includes('true') && billing.includes('acme') && billing.includes('12.5');
  } catch (e) { detail = 'error: ' + e.message; }
  await browser.close(); admin.close(); pages.close();
  console.log(ok ? ('DASHBOARD-SMOKE OK ' + detail) : ('DASHBOARD-SMOKE FAIL ' + detail));
  process.exit(ok ? 0 : 1);
})();
