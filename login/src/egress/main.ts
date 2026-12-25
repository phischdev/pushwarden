// The login browser's only way out: CONNECT to port 443 of public addresses. It visits foreign websites, so without
// this a page could reach services on the server, in the Docker networks or in the tailnet.
import { env, log } from '../shared/env.ts';
import { alsoBlock } from './addresses.ts';
import { egressProxy } from './proxy.ts';

alsoBlock(env('SERVER_ADDRESSES').split(',').filter((a) => a !== ''));
// Only these names, for a service that has just one place to go; empty: every public address
const only = (process.env.ONLY_HOSTS ?? '').split(',').filter((h) => h !== '');
egressProxy((host, reason) => log('refused', { host, reason }), only.length > 0 ? { only } : {}).listen(Number(env('PORT')), () => log('listening', { port: env('PORT') }));
