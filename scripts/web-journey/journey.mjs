// The web UI journey run by run.sh (see there). Exits non-zero if any step fails,
// the page throws, or an unexpected dialog opens (stored markup must never run).
import { chromium } from 'playwright';

const url = process.env.PASSBACK_URL;
const pw = process.env.PASSBACK_PW;
const out = process.env.PASSBACK_OUT;

const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1200, height: 760 } });
const cdp = await page.context().newCDPSession(page);
await cdp.send('WebAuthn.enable');
const authenticator = {
  protocol: 'ctap2', ctap2Version: 'ctap2_1', transport: 'internal', hasResidentKey: true,
  hasUserVerification: true, isUserVerified: true, hasPrf: true, automaticPresenceSimulation: true,
};
let { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', { options: authenticator });

const problems = [];
page.on('pageerror', (e) => problems.push('page error: ' + e.message));
// The kill switch asks to confirm; any other dialog (an alert a payload opened) fails.
page.on('dialog', (d) => {
  if (d.type() === 'confirm' && d.message().startsWith('Kill switch')) return d.accept();
  problems.push(`a ${d.type()} opened: ${d.message()}`);
  return d.dismiss();
});
let failed = 0;
const step = async (name, fn) => {
  try {
    await fn();
    console.log('ok   ' + name);
  } catch (e) {
    failed++;
    console.log('FAIL ' + name + ': ' + e.message.split('\n')[0]);
    await page.screenshot({ path: `${out}/fail-${name.replace(/\W+/g, '_')}.png` });
  }
};
const t = { timeout: 15000 };
const modalPassword = async () => {
  await page.fill('#modal-box input[type=password]', pw, t);
  await page.click('#modal-box button[type=submit]');
};

await step('pair (the code leaves the address bar)', async () => {
  await page.goto(url);
  await page.waitForSelector('#list li >> text=GitHub', t);
  if (page.url().includes('code=')) throw new Error('code still in the address bar');
});
await step('stored markup is shown as text', async () => {
  await page.waitForSelector('#list li >> text=<img src=x onerror=alert(1)>', t);
  if (await page.$('#list img, #list script')) throw new Error('markup became elements');
});
await step('new item, reveal, edit, history', async () => {
  await page.click('#new-item');
  await page.fill('#detail form input[type=text] >> nth=0', 'Server A');
  const rows = page.locator('#detail .frow');
  await rows.nth(0).locator('input').nth(1).fill('root');
  await rows.nth(1).locator('input').nth(1).fill('PB-WEB-secret');
  await page.click('#detail button[type=submit]');
  await page.waitForSelector('#detail h1 >> text=Server A', t);
  await page.click('#detail button:has-text("Reveal") >> nth=0');
  await page.waitForSelector('#detail .value >> text=PB-WEB-secret', t);
  await page.click('#detail button:has-text("Edit")');
  await page.fill('#detail form input[type=text] >> nth=0', 'Server B');
  await page.click('#detail button[type=submit]');
  await page.waitForSelector('#detail h1 >> text=Server B', t);
  await page.click('#detail button:has-text("History")');
  await page.waitForSelector('#modal-box td >> text=Server A', t);
  await page.click('#modal-box button:has-text("Close")');
});
await step('trash and restore', async () => {
  await page.click('#detail button:has-text("Move to trash")');
  await page.waitForSelector('#detail .badge >> text=in the trash', t);
  await page.click('#detail button:has-text("Restore")');
  await page.waitForSelector('#detail button:has-text("Edit")', t);
});
await step('a re-prompt item asks for the password, then QR', async () => {
  await page.click('#list li:has(div:text-is("GitHub"))');
  await page.waitForSelector('#detail .badge >> text=re-prompt', t);
  await page.click('#detail button:has-text("Reveal") >> nth=0');
  await modalPassword();
  await page.waitForSelector('#detail .value >> text=s1', t);
  await page.click('#detail button:has-text("QR") >> nth=1');
  await modalPassword();
  await page.waitForSelector('#modal-box canvas.qr', t);
  await page.click('#modal-box button:has-text("Close")');
});
await step('reports show the duplicate', async () => {
  await page.click('.tab[data-view=reports]');
  await page.waitForSelector('#rep-dups >> text=same site and username', t);
});
await step('audit log and access page', async () => {
  await page.click('.tab[data-view=audit]');
  await page.waitForSelector('#audit-rows td >> text=reveal', t);
  await page.click('.tab[data-view=dashboard]');
  await page.waitForSelector('#dash-facts >> text=unlocked', t);
});
await step('set up passkey unlock', async () => {
  await page.click('#passkey-add');
  await modalPassword();
  await page.waitForSelector('#passkey-state >> text=On for this vault', t);
});
await step('lock, then unlock with the passkey', async () => {
  await page.click('#lock');
  await page.waitForSelector('#passkey-unlock:visible', t);
  await page.click('#passkey-unlock');
  await page.waitForSelector('#list li', t);
});
await step('another passkey does not unlock', async () => {
  await cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId });
  ({ authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', { options: authenticator }));
  await page.click('#lock');
  await page.click('#passkey-unlock', t);
  await page.waitForSelector('#unlock-error >> text=Passkey', t);
  if (await page.isVisible('#list li')) throw new Error('unlocked');
});
await step('unlock with the password', async () => {
  await page.fill('#password', pw);
  await page.click('#unlock-form button[type=submit]');
  await page.waitForSelector('#list li', t);
});
await step('the kill switch unpairs the page', async () => {
  await page.click('#kill');
  await page.waitForSelector('#message-title >> text=Kill switch used', t);
  await page.reload();
  await page.waitForSelector('#message-title >> text=Not paired', t);
});

await browser.close();
for (const p of problems) console.log('FAIL ' + p);
console.log(failed || problems.length ? 'web journey FAILED' : 'web journey ok');
process.exit(failed || problems.length ? 1 : 0);
