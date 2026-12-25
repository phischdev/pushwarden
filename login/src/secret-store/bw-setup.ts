// One-time setup by the user, in a terminal: connects the CLI with their account. Everything happens in OUT, in memory; the
// host takes data.json and key from there only after all of it worked, so a typo leaves an existing connection alone.
// The CLI asks for the API key and the master password itself; we neither print nor keep the latter.
import { spawnSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { env } from '../shared/env.ts';

const out = env('OUT');
const bw = (args: string[], stdio: ('inherit' | 'ignore' | 'pipe')[]): string => {
  const r = spawnSync(env('BW_BIN'), args, { stdio, encoding: 'utf8', env: { ...process.env, BITWARDENCLI_APPDATA_DIR: out } });
  if (r.status !== 0) {
    console.error('\nAbgebrochen. Es hat sich nichts geändert; einfach noch einmal starten.');
    process.exit(1);
  }
  return r.stdout ?? '';
};

bw(['config', 'server', env('BW_SERVER')], ['ignore', 'ignore', 'ignore']); // would complain about the default server first
console.log('Schritt 1 von 2: persönlicher API-Key (Bitwarden, Web-Tresor: Einstellungen, Sicherheit, Schlüssel)');
bw(['login', '--apikey'], ['inherit', 'ignore', 'inherit']);
console.log('Schritt 2 von 2: Master-Passwort (wird nicht gespeichert)');
const session = bw(['unlock', '--raw'], ['inherit', 'pipe', 'inherit']).trim();
if (Buffer.from(session, 'base64').length !== 64) {
  console.error('Die CLI hat keinen Schlüssel geliefert. Es hat sich nichts geändert.');
  process.exit(1);
}
writeFileSync(join(out, 'key'), session, { mode: 0o600 });
console.log('Verbunden.');
