// An agent that replaced its browser: answers like Chromium, then sends nonsense over the WebSocket.
import { createHash } from 'node:crypto';
import { createServer } from 'node:http';
const s = createServer((q, r) => r.end(JSON.stringify({ webSocketDebuggerUrl: 'ws://10.231.1.10:9223/devtools/browser/abc' })));
s.on('upgrade', (q, sock) => {
  const key = createHash('sha1').update(q.headers['sec-websocket-key'] + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
  sock.write(`HTTP/1.1 101 x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${key}\r\n\r\n`);
  console.log('rogue websocket reached');
  sock.on('error', () => {}); sock.on('data', () => sock.write(Buffer.concat([Buffer.from([0x81, 8]), Buffer.from('not json')])));
});
s.listen(9223);
