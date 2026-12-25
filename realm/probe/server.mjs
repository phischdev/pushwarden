// Probe-MCP-Server für die Abnahme von Airlock (realms/warden/test-airlock.sh).
// Gibt nur Text zurück. Schreibt je Werkzeugaufruf eine JSON-Zeile mit dem, was wirklich über die Leitung kam
// (Argumente und _meta roh, vor dem SDK). Deshalb nur mit Testwerten benutzen.
import { createServer } from 'node:http';
import { NodeStreamableHTTPServerTransport } from '@modelcontextprotocol/node';
import { ProtocolError, ProtocolErrorCode, Server } from '@modelcontextprotocol/server';

const inputSchema = {
  type: 'object',
  properties: {
    text: { type: 'string' },
    // Name trifft die Standard-Schwärzung von Airlock ("key"); die Abnahme prüft, dass er sichtbar bleibt.
    key: { type: 'string' },
    // Nur ask_echo: der erste Aufruf mit diesem text "führt aus" (Zeile "ausgefuehrt") und antwortet dann mit
    // dieser Fehlermeldung. "http404" antwortet stattdessen mit HTTP 404, ohne auszuführen.
    stoerung: { type: 'string', enum: ['session not found', 'invalid session', 'http404', 'iserror'] },
  },
  required: ['text'],
  additionalProperties: false,
};
const namen = ['echo', 'ask_echo', 'never', 'unlisted'];
const gestoert = new Set();
const protokoll = (o) => console.log(JSON.stringify({ zeit: new Date().toISOString(), ...o }));

function mcpServer() {
  const s = new Server({ name: 'warden-probe', version: '1.0.0' }, { capabilities: { tools: {} } });
  s.setRequestHandler('tools/list', () => ({
    tools: namen.map((name) => ({ name, description: `Probe: ${name}`, inputSchema })),
  }));
  s.setRequestHandler('tools/call', (req) => {
    const { name, arguments: a = {} } = req.params;
    if (!namen.includes(name)) throw new ProtocolError(ProtocolErrorCode.InvalidParams, 'unbekannt');
    protokoll({ ereignis: 'ausgefuehrt', werkzeug: name, text: a.text });
    if (a.stoerung && a.stoerung !== 'http404' && !gestoert.has(a.text)) {
      gestoert.add(a.text);
      if (a.stoerung === 'iserror') {
        return { isError: true, content: [{ type: 'text', text: 'session not found' }] };
      }
      throw new ProtocolError(ProtocolErrorCode.InvalidRequest, a.stoerung);
    }
    return { content: [{ type: 'text', text: `${name}: ${a.text}` }] };
  });
  return s;
}

createServer(async (req, res) => {
  try {
    const teile = [];
    let laenge = 0;
    for await (const t of req) {
      laenge += t.length;
      if (laenge > 1_000_000) return void res.writeHead(413).end();
      teile.push(t);
    }
    const roh = Buffer.concat(teile).toString();
    const body = roh ? JSON.parse(roh) : undefined;
    if (body?.method === 'tools/call') {
      const { name, arguments: a, _meta } = body.params ?? {};
      protokoll({ ereignis: 'empfangen', werkzeug: name, arguments: a, _meta });
      if (a?.stoerung === 'http404' && !gestoert.has(a.text)) {
        gestoert.add(a.text);
        res.writeHead(404, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: body.id, error: { code: -32001, message: 'Session not found' } }));
        return;
      }
    }
    // Zustandslos: je Anfrage ein frischer Server, es gibt keine Sitzungen, die ablaufen könnten.
    const s = mcpServer();
    const t = new NodeStreamableHTTPServerTransport({ sessionIdGenerator: undefined });
    res.on('close', () => void t.close());
    await s.connect(t);
    await t.handleRequest(req, res, body);
  } catch (e) {
    protokoll({ ereignis: 'fehler', meldung: String(e) });
    if (!res.headersSent) res.writeHead(400);
    res.end();
  }
}).listen(8080, '0.0.0.0', () => protokoll({ ereignis: 'bereit' }));
// PID 1 im Container: ohne Handler würde SIGTERM ignoriert und "down" 10 s warten.
process.on('SIGTERM', () => process.exit(0));
