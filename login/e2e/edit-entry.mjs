// The user corrects a password on another device: the entry "wrong" gets the right one
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
const a = JSON.parse(readFileSync('/d/data/bw-account.json')), right = JSON.parse(readFileSync('/d/data/site.json')).password;
const env = { ...process.env, BITWARDENCLI_APPDATA_DIR: '/tmp/bw', HOME: '/tmp', BW_CLIENTID: a.clientId, BW_CLIENTSECRET: a.clientSecret, PW: a.password, BW_NOINTERACTION: 'true' };
const bw = (args, input) => { const r = spawnSync(process.env.BW_BIN, args, { env, input, encoding: 'utf8' }); if (r.status !== 0) { console.error(args[0], r.stderr.slice(0, 300)); process.exit(1); } return r.stdout.trim(); };
bw(['config', 'server', 'https://vault.test']); bw(['login', '--apikey']); env.BW_SESSION = bw(['unlock', '--passwordenv', 'PW', '--raw']);
const item = JSON.parse(bw(['list', 'items', '--search', 'wrong'])).find((i) => i.name === 'wrong'); item.login.password = right;
bw(['edit', 'item', item.id], Buffer.from(JSON.stringify(item)).toString('base64')); console.log('edited');
