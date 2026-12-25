// Adding another passkey (Settings): first confirm with an existing passkey, then create the new one here or open the
// link on another device. The code in the link works once and for 10 minutes.

const NS = 'http://www.w3.org/2000/svg';

// qrCode draws the rows from the server. Always dark on white with a margin of 4 modules, or some cameras fail to scan.
function qrCode(rows) {
  const n = rows.length + 8, svg = document.createElementNS(NS, 'svg'), path = document.createElementNS(NS, 'path');
  svg.setAttribute('viewBox', `0 0 ${n} ${n}`);
  svg.setAttribute('class', 'qr');
  svg.setAttribute('role', 'img');
  svg.setAttribute('aria-label', 'QR code with the link');
  path.setAttribute('d', rows.flatMap((r, y) => [...r].map((c, x) => (c === '1' ? `M${x + 4} ${y + 4}h1v1h-1z` : ''))).join(''));
  svg.append(path);
  return svg;
}

export function addPasskey({ el, button, api, once, withPasskey, say, ownForm, when, done }) {
  const box = el('div', { class: 'add-passkey' });

  const start = () => box.replaceChildren(
    el('p', {}, 'First confirm with a passkey you already have. Then create the new one here or on another device.'),
    button('Continue', 'primary', confirm));

  const confirm = () => once(null, { title: 'You confirm this', facts: [['Action', 'Add another passkey']] }, async (signal) => {
    const before = (await api('GET', '/api/passkeys', undefined, { signal })).passkeys.length;
    show(await withPasskey('/api/passkeys/code', signal), before);
  });

  const share = (link) => async () => {
    try {
      if (navigator.share) await navigator.share({ url: link });
      else { await navigator.clipboard.writeText(link); say('Link copied.'); }
    } catch (err) {
      if (err?.name !== 'AbortError') say('That didn’t work. Type the code on the other device instead.', true);
    }
  };

  function show(c, before) {
    box.replaceChildren(
      el('h3', {}, 'On this device'),
      el('p', {}, 'For example on a security key.'), ownForm(c.code),
      el('h3', {}, 'On another device'),
      el('p', {}, 'Scan this with its camera. The device needs a connection to Warden.'),
      qrCode(c.qr),
      el('p', {}, 'Or send the link, or open Warden there and type this code:'),
      el('p', { class: 'code' }, c.code.match(/.{1,4}/g).join('-')),
      button(navigator.share ? 'Share link' : 'Copy link', '', share(c.link)),
      el('p', { class: 'hint' }, `Works once, until ${when(c.expires)}. Anyone with the code and access to Warden can add a passkey.`));
    watch(c, before);
  }

  // Wait here until the other device is done. Ends with the deadline or when the view is gone.
  function watch(c, before) {
    const mine = box.firstChild, until = Date.now() + 10 * 60000;
    const timer = setInterval(async () => {
      if (!box.isConnected || box.firstChild !== mine) return clearInterval(timer);
      if (Date.now() > until) { clearInterval(timer); return start(); }
      if (document.hidden) return;
      const n = await api('GET', '/api/passkeys').then((k) => k.passkeys.length, () => 0);
      if (n > before && box.firstChild === mine && box.isConnected) { clearInterval(timer); await done(); }
    }, 3000);
  }

  start();
  return box;
}
