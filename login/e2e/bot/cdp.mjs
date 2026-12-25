// The smallest CDP client that does the job. Node 22 has WebSocket built in.
export async function connect(base) {
  const v = await (await fetch(`${base}/json/version`)).json();
  const ws = new WebSocket(v.webSocketDebuggerUrl);
  await new Promise((r, f) => { ws.onopen = r; ws.onerror = f; });
  let n = 0; const pending = new Map(); const listeners = [];
  ws.onmessage = (m) => { const d = JSON.parse(m.data); if (d.id) { pending.get(d.id)?.(d); pending.delete(d.id); } else listeners.forEach((h) => h(d)); };
  const send = (method, params = {}, sessionId) => new Promise((r) => { const id = ++n; pending.set(id, (d) => r(d.result ?? { error: d.error })); ws.send(JSON.stringify({ id, method, params, sessionId })); });
  const pages = async () => (await send('Target.getTargets')).targetInfos.filter((t) => t.type === 'page');
  const attach = async (targetId) => (await send('Target.attachToTarget', { targetId, flatten: true })).sessionId;
  return { send, pages, attach, listen: (h) => listeners.push(h), close: () => ws.close() };
}
