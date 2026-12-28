// The quickstart from the outside: register a passkey, let an agent call tools, approve and deny in the app.
import assert from 'node:assert/strict';
import { mkdirSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
const puppeteer = createRequire('/deps/')('puppeteer-core');

const ORIGIN = process.env.E2E_ORIGIN || 'https://warden.example.test';
const AGENTS = process.env.E2E_AGENTS || `${ORIGIN}/agents`;
const { CODE, TOKEN_CLAUDE_CODE, TOKEN_CODEX, TOKEN_NEWSLETTER_BOT } = process.env;
mkdirSync('/out', { recursive: true });
const ok = (text) => console.log(`PASS  ${text}`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function mcp(client, token, method, params, session = 'demo-session') {
  const res = await fetch(`${AGENTS}/${client}/mcp`, {
    method: 'POST', body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
    headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', 'x-airlock-session-id': session, ...(token ? { authorization: `Bearer ${token}` } : {}) },
  });
  const text = await res.text();
  if (!res.ok) return { status: res.status };
  const data = text.split('\n').filter((l) => l.startsWith('data:')).map((l) => JSON.parse(l.slice(5)));
  return (data.length ? data : [JSON.parse(text)]).find((m) => m.id === 1);
}
const call = (client, token, name, args = {}, session) => mcp(client, token, 'tools/call', { name, arguments: args }, session);
// Airlock wraps results in <untrusted-output …>, hence the line matches below.
const textOf = (r) => r.result?.content?.[0]?.text ?? r.error?.message ?? JSON.stringify(r);

// The browser may take a while to start on a busy machine
let browser;
for (let i = 0; !browser; i++) {
  browser = await puppeteer.connect({ browserURL: 'http://127.0.0.1:9222', defaultViewport: null }).catch((e) => { if (i >= 60) throw e; });
  if (!browser) await sleep(1000);
}
const page = await browser.newPage();
const errors = [];
page.on('pageerror', (e) => errors.push(e.message));
await page.setViewport({ width: 402, height: 874, deviceScaleFactor: 2, isMobile: true, hasTouch: true });
const cdp = await page.createCDPSession();
await cdp.send('WebAuthn.enable');
await cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } });
const shot = async (name) => {
  // The container has no system font; a phone shows its own.
  await page.evaluate(() => { const s = new CSSStyleSheet(); s.replaceSync('* { font-family: "Inter", "Liberation Sans", "Noto Sans", "DejaVu Sans", sans-serif !important; }'); document.adoptedStyleSheets = [s]; });
  await sleep(500); writeFileSync(`/out/${name}.png`, await page.screenshot());
};
const click = async (text, scope = 'body') => {
  const h = await page.waitForFunction((t, s) => [...document.querySelectorAll(`${s} button`)].find((b) => b.textContent.trim() === t && b.offsetParent && !b.disabled), { timeout: 15000 }, text, scope);
  // As a person would: read from the top, scroll only if the button is hidden behind the tab bar. The app ignores taps
  // on a request that was not fully on screen, or on a button that has only just appeared (against approving by accident).
  await page.evaluate(() => scrollTo(0, 0));
  await sleep(600);
  await h.evaluate((b) => { const over = b.getBoundingClientRect().bottom - (innerHeight - 100); if (over > 0) scrollBy(0, over); });
  await sleep(1800);
  await h.asElement().click();
};

setTimeout(async () => {
  console.error('FAIL  not finished after 100 seconds, see out/failure.png');
  writeFileSync('/out/failure.png', await page.screenshot());
  process.exit(1);
}, 100_000).unref();

// The list may still move (then the tap does not count), so try again until the agent has its answer.
async function decide(text, answer, prepare = async () => {}) {
  let result;
  answer.then((r) => { result = r; });
  for (let i = 0; i < 5 && !result; i++) {
    await prepare();
    await click(text, '#requests').catch(() => {});
    for (let t = 0; t < 12 && !result; t++) await sleep(250);
  }
  assert.ok(result, `no answer after "${text}"`);
  return textOf(result);
}

await page.goto(ORIGIN, { waitUntil: 'domcontentloaded' });
await page.waitForSelector('#login:not([hidden]) summary');
await page.click('#login summary');
await page.type('#login-register input[name=code]', CODE);
await page.type('#login-register input[name=name]', 'Test passkey');
await click('Create passkey', '#login');
await sleep(2000);
if (await page.$('#login:not([hidden])')) await click('Sign in with passkey', '#login');
await page.waitForSelector('#tabs:not([hidden])', { timeout: 20000 });
ok('passkey registered with the one-time code, signed in');

assert.equal((await call('claude-code', '', 'demo_read_echo', { text: 'x' })).status, 401); ok('no token: 401');
assert.equal((await call('claude-code', TOKEN_CODEX, 'demo_read_echo', { text: 'x' })).status, 401); ok('token of another client: 401');
const names = (await mcp('newsletter-bot', TOKEN_NEWSLETTER_BOT, 'tools/list', {})).result.tools.map((t) => t.name);
assert.deepEqual(names.sort(), ['mail_elevated_send-message', 'mail_read_search-messages']); ok('a client sees only its own tools');
assert.match(textOf(await call('claude-code', TOKEN_CLAUDE_CODE, 'demo_read_echo', { text: 'hello' })), /^echo: hello$/m); ok('allowed tool runs without asking');
assert.match(textOf(await call('claude-code', TOKEN_CLAUDE_CODE, 'demo/echo', { text: 'x' })), /not available/i); ok('original tool name is blocked');
assert.match(textOf(await call('claude-code', TOKEN_CLAUDE_CODE, 'github_unsorted_create-branch', { repository: 'acme/website' })), /not sorted|not available/i); ok('a tool in no level is refused, although the service is allowed');
assert.match(textOf(await call('claude-code', TOKEN_CLAUDE_CODE, 'github_elevated_delete-branch', { repository: 'acme/website' })), /not available|denied|not allowed/i); ok('a blocked tool is refused without asking');

let answer = call('claude-code', TOKEN_CLAUDE_CODE, 'demo_elevated_ask-echo', { text: 'please', _airlock: { reason: 'Checking the quickstart.' } });
assert.match(await decide('Approve once', answer), /^ask_echo: please$/m); ok('asked, approved with passkey, executed');
answer = call('claude-code', TOKEN_CLAUDE_CODE, 'demo_elevated_ask-echo', { text: 'no', _airlock: { reason: 'Checking the quickstart.' } });
assert.match(await decide('Deny', answer), /denied/i); ok('asked, denied, not executed');

// Screenshots, invented data
await page.emulateMediaFeatures([{ name: 'prefers-color-scheme', value: 'light' }]);
answer = call('claude-code', TOKEN_CLAUDE_CODE, 'github_elevated_merge-pull-request', { repository: 'acme/website', pull_number: 128, merge_method: 'squash', _airlock: { reason: 'All checks are green and the review is approved.' } }, 'claude-code:release-notes');
await page.waitForFunction(() => document.body.innerText.includes('acme/website'), { timeout: 15000 });
await sleep(2500); await shot('request');
// "15 min" alone covers only the same arguments; the tap on the tool widens the rule to all its calls.
const pick = (...labels) => () => page.evaluate((ls) => { for (const l of ls) [...document.querySelectorAll('#requests [role=radio]')].find((b) => b.textContent === l)?.click(); }, labels);
await decide('Approve', answer, pick('15 min')); ok('these arguments approved for 15 minutes');
const merge = (pull_number) => call('claude-code', TOKEN_CLAUDE_CODE, 'github_elevated_merge-pull-request', { repository: 'acme/website', pull_number, _airlock: { reason: 'Checking the quickstart.' } }, 'claude-code:release-notes');
answer = merge(129);
assert.equal(await Promise.race([answer.then(() => 'ran'), page.waitForFunction(() => document.querySelector("#requests").textContent.includes("129"), { timeout: 15000 }).then(() => 'asks')]), 'asks');
await decide('Approve', answer, pick('merge-pull-request', '15 min')); ok('other arguments ask again; the tool approved for 15 minutes');
assert.match(textOf(await merge(130)), /done/); ok('a call with new arguments runs under that rule');
answer = call('newsletter-bot', TOKEN_NEWSLETTER_BOT, 'mail_elevated_send-message', { to: 'team@example.com', subject: 'Weekly digest', _airlock: { reason: 'Checking the quickstart.' } });
await decide('Deny', answer);
for (const t of ['list-issues', 'get-file']) await call('codex', TOKEN_CODEX, `github_read_${t}`, { repository: 'acme/website' });
for (const tab of ['log', 'rules']) { await page.click(`#tabs [data-tab=${tab}]`); await sleep(2500); await shot(tab); }
assert.deepEqual(errors, []); ok('no script errors in the page');
await browser.disconnect();
