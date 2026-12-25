// Kleinster CDP-Client. Node 22 hat WebSocket eingebaut.
export async function verbinde(basis) {
  const v = await (await fetch(`${basis}/json/version`)).json();
  const ws = new WebSocket(v.webSocketDebuggerUrl);
  await new Promise((r, f) => { ws.onopen = r; ws.onerror = f; });
  let n = 0; const offen = new Map(); const hoerer = [];
  ws.onmessage = (m) => { const d = JSON.parse(m.data); if (d.id) { offen.get(d.id)?.(d); offen.delete(d.id); } else hoerer.forEach((h) => h(d)); };
  const ruf = (method, params = {}, sessionId) => new Promise((r) => { const id = ++n; offen.set(id, (d) => r(d.result ?? { fehler: d.error })); ws.send(JSON.stringify({ id, method, params, sessionId })); });
  const seiten = async () => (await ruf('Target.getTargets')).targetInfos.filter((t) => t.type === 'page');
  const an = async (targetId) => (await ruf('Target.attachToTarget', { targetId, flatten: true })).sessionId;
  return { ruf, seiten, an, hoere: (h) => hoerer.push(h), zu: () => ws.close() };
}
