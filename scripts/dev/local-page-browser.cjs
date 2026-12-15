// Invoked in the existing runner by verify-local-page.py. stdin is a private pipe.
const fs = require('node:fs');
const { chromium } = require('playwright');

const pageURL = 'http://liminwall-local-page.invalid:18080/index.html';

async function verify() {
  const { username, password, marker } = JSON.parse(fs.readFileSync(0, 'utf8'));
  // Background requests use a closed loopback port. Only the fixed page gets the real proxy.
  const pac = `function FindProxyForURL(url, host) {
    return host === "liminwall-local-page.invalid" ? "PROXY ${process.argv[1]}:18788" : "PROXY 127.0.0.1:1";
  }`;
  const browser = await chromium.launch({
    executablePath: chromium.executablePath(),
    args: [
      '--proxy-pac-url=data:application/x-ns-proxy-autoconfig;base64,' + Buffer.from(pac).toString('base64'),
      '--host-resolver-rules=MAP liminwall-local-page.invalid ~NOTFOUND',
    ],
  });
  try {
    const context = await browser.newContext({
      serviceWorkers: 'block', javaScriptEnabled: false, httpCredentials: { username, password },
    });
    context.setDefaultTimeout(5000);
    await context.route('**/*', route => {
      const r = route.request();
      return r.url() === pageURL && r.method() === 'GET' && r.isNavigationRequest()
        ? route.continue() : route.abort();
    });
    const page = await context.newPage();
    const response = await page.goto(pageURL, { waitUntil: 'load', timeout: 15000 });
    const h1 = page.locator('h1');
    if (!response || response.status() !== 200 || page.url() !== pageURL ||
        response.request().redirectedFrom() || await h1.textContent() !== 'liminwall-check-target-ok' ||
        await h1.getAttribute('data-run') !== marker) {
      throw new Error('unexpected page response');
    }
    console.log('browser=Chromium navigations=1 status=200 h1=liminwall-check-target-ok run_marker=matched');
  } finally {
    await browser.close();
  }
}

verify().catch(error => {
  // Emit only the category and network result. Never dump the browser config.
  const network = String(error.message).match(/net::ERR_[A-Z_]+/);
  console.error('local page check failed', error.name, network ? network[0] : '');
  process.exitCode = 1;
});
