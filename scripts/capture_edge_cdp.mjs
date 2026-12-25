import fs from 'node:fs';
import path from 'node:path';

const baseUrl = process.argv[2] || 'http://127.0.0.1:4173';
const cdpPort = Number(process.argv[3] || 9229);
const outDir = process.argv[4] || 'reports/screenshots/phase6';
const username = process.argv[5] || process.env.E2E_ADMIN_USER;
const password = process.argv[6] || process.env.E2E_ADMIN_PASS;
if (!username || !password) {
  console.error('ERROR: Pass <username> <password> args or set E2E_ADMIN_USER and E2E_ADMIN_PASS.');
  process.exit(1);
}

fs.mkdirSync(outDir, { recursive: true });

async function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function getWsUrl() {
  for (let i = 0; i < 40; i++) {
    try {
      const res = await fetch(`http://127.0.0.1:${cdpPort}/json/list`);
      const list = await res.json();
      const page = list.find((t) => t.type === 'page') || list[0];
      if (page?.webSocketDebuggerUrl) return page.webSocketDebuggerUrl;
    } catch {
      // retry
    }
    await sleep(250);
  }
  throw new Error('Edge CDP endpoint did not become ready in time');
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
          reject(new Error(`CDP timeout after ${timeoutMs}ms on ${method}`));
        }
      }, timeoutMs);
      this.pending.set(id, {
        resolve: (v) => {
          clearTimeout(timer);
          resolve(v);
        },
        reject: (e) => {
          clearTimeout(timer);
          reject(e);
        },
      });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  async eval(expression) {
    const res = await this.send('Runtime.evaluate', {
      expression,
      awaitPromise: true,
      returnByValue: true,
    });
    if (res.exceptionDetails) {
      throw new Error(`Eval exception: ${JSON.stringify(res.exceptionDetails)}`);
    }
    return res.result?.value;
  }

  async setViewport(width, height, mobile = false) {
    await this.send('Emulation.setDeviceMetricsOverride', {
      width,
      height,
      deviceScaleFactor: 1,
      mobile,
    });
  }

  async goto(url) {
    console.error('[CDP] Navigating to', url);
    await this.send('Page.navigate', { url });
    await sleep(1200);
  }

  async waitForText(text, timeoutMs = 12000) {
    const start = Date.now();
    while (Date.now() - start < timeoutMs) {
      const found = await this.eval(`Boolean(document.body && document.body.innerText && document.body.innerText.includes(${JSON.stringify(text)}))`);
      if (found) return true;
      await sleep(250);
    }
    return false;
  }

  async clickNavLink(routePath) {
    console.error('[CDP] SPA navigating to', routePath);
    const ok = await this.eval(`(() => {
      const a = document.querySelector('header nav a[href="' + ${JSON.stringify(routePath)} + '"]');
      if (!a) return false;
      a.click();
      return true;
    })()`);
    if (!ok) {
      await this.goto(`${baseUrl}${routePath}`);
    } else {
      await sleep(700);
    }
  }

  async clickButtonByText(text) {
    return await this.eval(`(() => {
      const btns = Array.from(document.querySelectorAll('button'));
      const target = btns.find((b) => b.innerText && b.innerText.trim().includes(${JSON.stringify(text)}));
      if (!target) return false;
      target.click();
      return true;
    })()`);
  }

  async screenshot(filename) {
    await sleep(700);
    const { data } = await this.send('Page.captureScreenshot', { format: 'png' });
    const fullPath = path.join(outDir, filename);
    fs.writeFileSync(fullPath, Buffer.from(data, 'base64'));
    return fullPath;
  }
}

async function main() {
  const wsUrl = await getWsUrl();
  const ws = new WebSocket(wsUrl);
  await new Promise((resolve, reject) => {
    ws.addEventListener('open', resolve);
    ws.addEventListener('error', reject);
  });

  const cdp = new CdpClient(ws);
  await cdp.send('Page.enable');
  await cdp.send('Runtime.enable');
  await cdp.send('Log.enable');
  await cdp.setViewport(1440, 900, false);

  // Navigate to login and capture login view before signing in via real UI form
  await cdp.goto(`${baseUrl}/login`);
  const hasLogin = await cdp.waitForText('CyberSentinel AI SIEM', 8000);
  if (!hasLogin) throw new Error('Login screen did not load');

  const captured = [];
  captured.push(await cdp.screenshot('login.png'));

  await cdp.eval(`(() => {
    const u = document.querySelector('#siem-username');
    const p = document.querySelector('#siem-password');
    if (!u || !p) throw new Error('Login inputs not found');
    const setVal = (el, val) => {
      const proto = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value').set;
      proto.call(el, val);
      el.dispatchEvent(new Event('input', { bubbles: true }));
    };
    setVal(u, ${JSON.stringify(username)});
    setVal(p, ${JSON.stringify(password)});
    document.querySelector('button[type="submit"]')?.click();
  })()`);

  const dashLoaded = await cdp.waitForText('Active Alerts', 12000);
  if (!dashLoaded) throw new Error('Dashboard did not load after real UI sign-in');
  await sleep(1200);

  captured.push(await cdp.screenshot('dashboard_1440x900.png'));

  await cdp.setViewport(1366, 768, false);
  await sleep(500);
  captured.push(await cdp.screenshot('dashboard_1366x768.png'));

  await cdp.setViewport(1920, 1080, false);
  await sleep(500);
  captured.push(await cdp.screenshot('dashboard_1920x1080.png'));

  await cdp.setViewport(390, 844, true);
  await sleep(500);
  captured.push(await cdp.screenshot('mobile_dashboard.png'));

  await cdp.setViewport(1440, 900, false);

  await cdp.clickNavLink('/logs');
  await cdp.waitForText('Monitoring Scheduler Control', 10000);
  captured.push(await cdp.screenshot('live_monitoring.png'));

  await cdp.clickNavLink('/threats');
  await cdp.waitForText('Threats, Correlations', 10000);
  await cdp.clickButtonByText('Human Approvals');
  await cdp.waitForText('Human-in-the-Loop Approval Gateway', 8000);
  await sleep(600);
  captured.push(await cdp.screenshot('human_approvals.png'));

  await cdp.clickNavLink('/agents');
  await cdp.waitForText('Agent Operations Centre', 10000);
  await cdp.clickButtonByText('Workflow Visualization');
  await cdp.waitForText('Dynamic Workflow Visualization', 8000);
  await sleep(1000);
  captured.push(await cdp.screenshot('agent_operations.png'));

  await cdp.clickNavLink('/intelligence');
  await cdp.waitForText('Indexed Knowledge Sources', 10000);
  await cdp.waitForText('mitre_attack', 15000);
  await sleep(700);
  captured.push(await cdp.screenshot('knowledge_intelligence.png'));

  await cdp.clickButtonByText('Model Analytics');
  await cdp.waitForText('Supervised & Anomaly Model Comparison', 8000);
  await cdp.waitForText('xgboost', 12000);
  await sleep(700);
  captured.push(await cdp.screenshot('model_analytics.png'));

  await cdp.clickButtonByText('Model Generalization');
  await cdp.waitForText('Honest Generalization Notice', 8000);
  await sleep(600);
  captured.push(await cdp.screenshot('intelligence_generalization.png'));

  await cdp.clickNavLink('/reports');
  await cdp.waitForText('Security & Compliance Reports', 10000);
  await sleep(600);
  captured.push(await cdp.screenshot('reports.png'));

  await cdp.clickNavLink('/settings');
  await cdp.waitForText('Platform Settings', 10000);
  await cdp.clickButtonByText('System Health');
  await cdp.waitForText('FastAPI Readiness', 10000);
  await sleep(700);
  captured.push(await cdp.screenshot('settings_health.png'));

  const domText = await cdp.eval(`document.body ? document.body.innerText : ''`);
  const domAnomalies = ['NaN', 'undefined'].filter((tok) => new RegExp('\\\\b' + tok + '\\\\b').test(domText || ''));

  console.log(JSON.stringify({ ok: true, captured, console_errors: cdp.errors, dom_anomalies: domAnomalies }, null, 2));
  ws.close();
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
