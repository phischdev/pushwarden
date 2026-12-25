import { lookup } from 'node:dns/promises';
import { BlockList, isIP } from 'node:net';

// Everything that is not the public internet: own machine, Docker and home networks, Tailscale (100.64/10), cloud
// metadata (169.254), documentation, multicast. From the IANA special-purpose registries.
const V4 = ['0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12', '192.0.0.0/24', '192.0.2.0/24', '192.88.99.0/24',
  '192.168.0.0/16', '198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/4', '240.0.0.0/4'];
const blocked = new BlockList();
for (const net of V4) {
  const [address, bits] = net.split('/') as [string, string];
  blocked.addSubnet(address, Number(bits), 'ipv4');
}
// IPv6: only global unicast 2000::/3 counts as public, minus the parts of it that are not.
const global6 = new BlockList();
global6.addSubnet('2000::', 3, 'ipv6');
const special6 = new BlockList();
for (const [address, bits] of [['2001::', 23], ['2001:db8::', 32], ['2002::', 16], ['3fff::', 20]] as const) special6.addSubnet(address, bits, 'ipv6');

/** The server's own public addresses: from in here they lead to the host itself, past the rules for the internet. */
export function alsoBlock(addresses: string[]): void {
  for (const a of addresses) {
    if (isIP(a) === 0) throw new Error(`not an address: ${a}`);
    if (isIP(a) === 4) blocked.addAddress(a, 'ipv4');
    else special6.addSubnet(a, 64, 'ipv6'); // a server has its whole /64
  }
}

export function isPublic(address: string): boolean {
  switch (isIP(address)) {
    case 4:
      return !blocked.check(address, 'ipv4');
    case 6:
      return global6.check(address, 'ipv6') && !special6.check(address, 'ipv6');
    default:
      return false;
  }
}

/** Host and port of a CONNECT request, or null. Only names: a certificate for a bare address is not a normal website. */
export function parseTarget(target: string): string | null {
  const m = /^([a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?):443$/i.exec(target);
  return m === null || isIP(m[1]!) !== 0 ? null : m[1]!;
}

/**
 * Addresses to connect to. The caller connects to one of these, never to the name again: a second lookup could give
 * another answer (DNS rebinding). One private address among them rejects the name altogether.
 */
export async function publicAddresses(name: string, resolve: (n: string) => Promise<string[]> = system): Promise<string[]> {
  const found = await resolve(name);
  return found.every(isPublic) ? found : [];
}

const system = async (name: string): Promise<string[]> => (await lookup(name, { all: true })).map((a) => a.address);
