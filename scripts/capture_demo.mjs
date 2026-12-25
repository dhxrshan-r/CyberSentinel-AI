import fs from 'node:fs';
import path from 'node:path';

const baseUrl = process.argv[2] || 'http://127.0.0.1:4173';
const cdpPort = Number(process.argv[3] || 9231);
const outDir = process.argv[4] || 'reports/screenshots/phase8/demo';
const username = process.argv[5] || process.env.E2E_ADMIN_USER;
const password = process.argv[6] || process.env.E2E_ADMIN_PASS;
if (!username || !password) {
  console.error('ERROR: Pass <username> <password> args or set E2E_ADMIN_USER and E2E_ADMIN_PASS.');
  process.exit(1);
}

fs.mkdirSync(outDir, { recursive: true });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function getWsUrl() {
  for (let i = 0; i < 40; i++) {
    try {
      const res = await fetch(`http://127.0.0.1:${cdpPort}/json/list`);
      const list = await res.json();
      const page = list.find((t) => t.type === 'page') || list[0];
      if (page?.webSocketDebuggerUrl) return page.webSocketDebuggerUrl;
    } catch {}
    await sleep(250);
  }
  throw new Error('Edge CDP endpoint did not become ready');
}

class CdpClient {
  constructor(ws) {
    this.ws = ws;
    this.id = 0;
    this.pending = new Map();
    this.errors = [];
    ws.addEventListener('message', (ev) => {
      const msg = JSON.parse(String(ev.data));
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(JSON.stringify(msg.error)));
        else resolve(msg.result);
      } else if (msg.method === 'Runtime.exceptionThrown') {
        this.errors.push(msg.params?.exceptionDetails?.text || 'Runtime exception');
      } else if (msg.method === 'Log.entryAdded' && msg.params?.entry?.level === 'error') {
        this.errors.push(msg.params.entry.text || 'Console error');
      }
    });
  }
  send(method, params = {}, timeoutMs = 15000) {
    const id = ++this.id;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        if (this.pending.has(id)) {
          this.pending.delete(id);
          reject(new Error(`CDP timeout on ${method}`));
        }
      }, timeoutMs);
      this.pending.set(id, {
        resolve: (v) => { clearTimeout(timer); resolve(v); },
        reject: (e) => { clearTimeout(timer); reject(e); },
      });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }
  async eval(expression) {
    const res = await this.send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
    if (res.exceptionDetails) throw new Error(JSON.stringify(res.exceptionDetails));
    return res.result?.value;
  }
  async waitForText(text, timeoutMs = 12000) {
    const start = Date.now();
    while (Date.now() - start < timeoutMs) {
      const ok = await this.eval(`document.body && document.body.innerText.includes(${JSON.stringify(text)})`);
      if (ok) return true;
      await sleep(250);
    }
    return false;
  }
  async clickNavLink(hrefPart) {
    await this.eval(`(() => {
      const a = Array.from(document.querySelectorAll('a')).find(el => (el.getAttribute('href')||'').includes(${JSON.stringify(hrefPart)}));
      if (!a) throw new Error('Missing nav link ' + ${JSON.stringify(hrefPart)});
      a.click();
    })()`);
    await sleep(600);
  }
  async clickButtonByText(txt) {
    await this.eval(`(() => {
      const b = Array.from(document.querySelectorAll('button')).find(el => (el.textContent||'').includes(${JSON.stringify(txt)}));
      if (!b) throw new Error('Missing button ' + ${JSON.stringify(txt)});
      b.click();
    })()`);
    await sleep(600);
  }
  async screenshot(name) {
    const { data } = await this.send('Page.captureScreenshot', { format: 'png' });
    const file = path.join(outDir, name);
    fs.writeFileSync(file, Buffer.from(data, 'base64'));
    return file;
  }
}

async function main() {
  const wsUrl = await getWsUrl();
  const ws = new WebSocket(wsUrl);
  await new Promise((r) => ws.addEventListener('open', r, { once: true }));
  const cdp = new CdpClient(ws);
  await cdp.send('Page.enable');
  await cdp.send('Runtime.enable');
  await cdp.send('Log.enable');
  await cdp.send('Emulation.setDeviceMetricsOverride', { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });

  await cdp.send('Page.navigate', { url: `${baseUrl}/login` });
  await cdp.waitForText('CyberSentinel AI SIEM', 8000);
  await cdp.eval(`(() => {
    const setVal = (el, val) => {
      const proto = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value').set;
      proto.call(el, val);
      el.dispatchEvent(new Event('input', { bubbles: true }));
    };
    setVal(document.querySelector('#siem-username'), ${JSON.stringify(username)});
    setVal(document.querySelector('#siem-password'), ${JSON.stringify(password)});
    document.querySelector('button[type="submit"]')?.click();
  })()`);
  await cdp.waitForText('Active Alerts', 12000);
  await sleep(1000);

  const captured = [];
  captured.push(await cdp.screenshot('01_demo_dashboard.png'));

  await cdp.clickNavLink('/logs');
  await cdp.waitForText('Monitoring Scheduler Control', 10000);
  captured.push(await cdp.screenshot('02_demo_replay_monitoring.png'));

  await cdp.clickNavLink('/agents');
  await cdp.waitForText('Agent Operations Centre', 10000);
  await cdp.clickButtonByText('Workflow Visualization');
  await sleep(800);
  captured.push(await cdp.screenshot('03_demo_agent_workflow.png'));

  await cdp.clickNavLink('/intelligence');
  await cdp.waitForText('Indexed Knowledge Sources', 10000);
  captured.push(await cdp.screenshot('04_demo_intelligence.png'));

  await cdp.clickNavLink('/threats');
  await cdp.clickButtonByText('Human Approvals');
  await cdp.waitForText('Human-in-the-Loop Approval Gateway', 8000);
  captured.push(await cdp.screenshot('05_demo_human_approvals.png'));

  await cdp.clickNavLink('/reports');
  await cdp.waitForText('Security & Compliance Reports', 10000);
  captured.push(await cdp.screenshot('06_demo_reports.png'));

  await cdp.clickNavLink('/settings');
  await cdp.clickButtonByText('System Health');
  await cdp.waitForText('FastAPI Readiness', 10000);
  captured.push(await cdp.screenshot('07_demo_system_health.png'));

  console.log(JSON.stringify({ ok: true, captured, console_errors: cdp.errors }, null, 2));
  ws.close();
}

main().catch((err) => { console.error(err); process.exit(1); });
