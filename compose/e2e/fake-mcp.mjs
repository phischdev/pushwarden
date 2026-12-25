// Invented MCP servers for the test and the screenshots. They do nothing.
import { createServer } from 'node:http';
const tools = {
  '/github': { list_issues: true, get_file: true, create_branch: false, merge_pull_request: false, delete_branch: false },
  '/mail': { search_messages: true, send_message: false },
};
createServer(async (req, res) => {
  let body = '';
  for await (const c of req) body += c;
  const mine = tools[req.url];
  if (!mine || req.method !== 'POST') return res.writeHead(405).end();
  const { id, method, params } = JSON.parse(body);
  if (id === undefined) return res.writeHead(202).end();
  const result = {
    initialize: () => ({ protocolVersion: params.protocolVersion, capabilities: { tools: {} }, serverInfo: { name: 'fake', version: '1' } }),
    ping: () => ({}),
    'tools/list': () => ({ tools: Object.entries(mine).map(([name, readOnlyHint]) => ({ name, description: `Invented: ${name}`, inputSchema: { type: 'object' }, annotations: { readOnlyHint } })) }),
    'tools/call': () => { console.log(JSON.stringify({ executed: params.name })); return { content: [{ type: 'text', text: `${params.name}: done` }] }; },
  }[method]?.();
  res.writeHead(200, { 'content-type': 'application/json' });
  res.end(JSON.stringify({ jsonrpc: '2.0', id, ...(result ? { result } : { error: { code: -32601, message: 'unknown method' } }) }));
}).listen(8080);
