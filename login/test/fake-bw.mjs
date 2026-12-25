#!/usr/bin/env node
// Stands in for Bitwarden's CLI. Its data.json: { status, items }. The "server" is the file FAKE_SERVER: { items, answer };
// it adds a dot to FAKE_SERVER.syncs for every sync.
// "list items --search x" and "--url x" match like the real CLI, as far as backend.ts describes it.
import { appendFileSync, readFileSync, writeFileSync } from 'node:fs';
import { forSite, search } from '../src/secret-store/backend.ts';
const data = `${process.env.BITWARDENCLI_APPDATA_DIR}/data.json`;
const local = JSON.parse(readFileSync(data, 'utf8')), server = JSON.parse(readFileSync(process.env.FAKE_SERVER, 'utf8')), [command, , option, value] = process.argv.slice(2);
const save = (x) => writeFileSync(data, JSON.stringify(x));
const filter = (items) => (option === '--search' ? search(items, value) : option === '--url' ? forSite(items, new URL(value)) : items);
if (command === 'sync') {
  appendFileSync(`${process.env.FAKE_SERVER}.syncs`, '.');
  if (server.answer === 'logout') save({ status: 'unauthenticated', items: [] });
  if (server.answer === 'crash') writeFileSync(data, '{"status":"unlo'); // killed while writing
  if (server.answer !== 'ok') process.exit(1);
  save({ ...local, items: server.items });
} else if (command === 'status') console.log(JSON.stringify({ status: local.status === 'unlocked' && process.env.BW_SESSION !== 'key' ? 'locked' : local.status }));
else if (command === 'list' && local.status === 'unlocked' && process.env.BW_SESSION === 'key') console.log(JSON.stringify(filter(local.items)));
else process.exit(1);
