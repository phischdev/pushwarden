// Weiteren Passkey anlegen (Settings): erst mit einem vorhandenen Passkey bestätigen, dann hier anlegen
// oder den Link auf einem anderen Gerät öffnen. Der Code im Link gilt einmal und 10 Minuten.

const NS = 'http://www.w3.org/2000/svg';

// qrCode zeichnet die Zeilen vom Server. Immer dunkel auf weiß mit 4 Modulen Rand, sonst scannen manche Kameras nicht.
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

export function addPasskey({ el, button, api, once, say, getPasskey, registerForm, when, done }) {
  const box = el('div', { class: 'add-passkey' });

  const start = () => box.replaceChildren(
    el('p', {}, 'First confirm with a passkey you already have. Then create the new one here or on another device.'),
    button('Continue', 'primary', confirm));

  const confirm = () => once(null, { title: 'You confirm this', facts: [['Action', 'Add another passkey']] }, async (signal) => {
    const options = await api('POST', '/api/passkeys/code/begin');
    const before = (await api('GET', '/api/passkeys')).passkeys.length;
    show(await api('POST', '/api/passkeys/code/finish', await getPasskey(options, signal)), before);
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
    const here = registerForm(finish, c.code);
    box.replaceChildren(
      el('h3', {}, 'On this device'),
      el('p', {}, 'For example on a security key.'), here,
      el('h3', {}, 'On another device'),
      el('p', {}, 'Scan this with its camera. The device needs a connection to Warden.'),
      qrCode(c.qr),
      el('p', {}, 'Or send the link, or open Warden there and type this code:'),
      el('p', { class: 'code' }, c.code.match(/.{1,4}/g).join('-')),
      button(navigator.share ? 'Share link' : 'Copy link', '', share(c.link)),
      el('p', { class: 'hint' }, `Works once, until ${when(c.expires)}. Anyone with the code and access to Warden can add a passkey.`));
    watch(c, before);
  }

  async function finish() { box.replaceChildren(); await done(); }

  // Hier warten, bis das andere Gerät fertig ist. Endet mit der Frist oder wenn die Ansicht weg ist.
  function watch(c, before) {
    const mine = box.firstChild, until = Date.now() + 10 * 60000;
    const timer = setInterval(async () => {
      if (!box.isConnected || box.firstChild !== mine) return clearInterval(timer);
      if (Date.now() > until) { clearInterval(timer); return start(); }
      if (document.hidden) return;
      const n = await api('GET', '/api/passkeys').then((k) => k.passkeys.length, () => 0);
      if (n > before && box.firstChild === mine && box.isConnected) { clearInterval(timer); await finish(); }
    }, 3000);
  }

  start();
  return box;
}
