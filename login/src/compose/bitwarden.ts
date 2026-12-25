// "./warden login bitwarden": connects secret-store with a Bitwarden account (service login-bitwarden, uid 10016).
// bw-setup.ts asks for the API key and the master password in the terminal and works in memory (/tmp is a tmpfs). Only
// when all of it worked are the CLI's data and the session key moved to the volumes, so a typo leaves an existing
// connection alone. The wrapper stops secret-store meanwhile, so no running lookup sees half of it.
import { spawnSync } from 'node:child_process';
import { chmodSync, copyFileSync, mkdtempSync, renameSync } from 'node:fs';

const out = mkdtempSync('/tmp/setup-');
const r = spawnSync(process.execPath, ['--disable-warning=ExperimentalWarning', 'src/secret-store/bw-setup.ts'], { stdio: 'inherit', env: { ...process.env, OUT: out } });
if (r.status !== 0) process.exit(r.status ?? 1);
const move = (from: string, to: string, mode: number): void => {
  copyFileSync(from, `${to}.next`);
  chmodSync(`${to}.next`, mode);
  renameSync(`${to}.next`, to);
};
move(`${out}/data.json`, '/data/bitwarden/data.json', 0o600);
move(`${out}/key`, '/session/key', 0o400);
console.log('Done. The session key is stored in the Docker volume login-session; see login/README.md.');
