# Installation with Docker Compose

Time: about 15 minutes, most of it waiting for the first build. For NixOS see [nixos.md](nixos.md).

## 1. Requirements

- Docker Engine with Compose 2.30 or later (`docker compose version`)
- about 5 GB of free disk while the gateway is built from source, 1 GB afterwards
- a host name that your phone and your computer reach over HTTPS

**Choose the host name carefully.** Passkeys, push subscriptions and the app on your home screen belong to it. If it changes, you register everything again.

## 2. HTTPS

Browsers offer passkeys only on a page with a valid certificate. Pick one way.

### Only this machine: localhost

No domain and no certificate: browsers treat `localhost` as secure. Set `domain: localhost` and `https: none`. The app is then at `http://localhost:8798`, agents connect to `http://localhost:4111/agents/<agent>/mcp`. You approve in a browser tab on the same machine; pushes to your phone need one of the ways below. Example: [examples/localhost](../examples/localhost).

### A: Tailscale (private, recommended)

The app stays reachable only for your own devices. In the Tailscale admin console, under DNS, enable MagicDNS and HTTPS certificates. Tailscale then publishes the machine name in the public certificate logs, so do not use a name that gives something away.

In `warden.yaml`:

```yaml
domain: myserver.my-tailnet.ts.net
https: none
```

On the server:

```bash
tailscale serve --bg --https=443 8798
tailscale serve --bg --https=443 --set-path=/agents http://127.0.0.1:4111/agents
```

The second line lets agents on other devices in; agents on the same machine can use `http://127.0.0.1:4111`. These two commands follow the [Tailscale documentation](https://tailscale.com/kb/1242/tailscale-serve) but are not covered by our automated test.

### B: Your own domain with the bundled Caddy

The domain must point to the server, and ports 80 and 443 must be reachable and free. Caddy then gets a certificate from Let's Encrypt.

```yaml
domain: warden.example.com
https: caddy
```

This puts the sign-in page on the internet. It accepts only registered passkeys, and new ones need a one-time code from the server. Still, a private network is the smaller target.

Another reverse proxy works too: send `/agents/*` to `127.0.0.1:4111`, everything else to `127.0.0.1:8798`, do not buffer responses, and allow requests to stay open as long as your `approval_timeout`.

## 3. Start

```bash
cd compose
cp airlock.example.yaml airlock.yaml    # servers, services, agents; starts with a harmless demo
cp warden.example.yaml warden.yaml      # set domain and https
./warden token claude-code              # prints the token once, keep it for step 5
./warden apply
```

`apply` builds the images, lets Airlock check the configuration and starts the services. If the configuration is wrong, it says where and changes nothing that is running.

## 4. Your passkey and your phone

```bash
./warden passkey
```

1. Open `https://<your domain>`, then **Create a passkey on this device**, and enter the code. It works once, for 10 minutes.
2. Add a second, independent passkey under **Settings**, for example on a security key. If you lose the only one, you need the server to get back in.
3. **iPhone and iPad** (iOS 16.4 or later): open the page in Safari, choose Share, then **Add to Home Screen**, and open it from there. Only then can you turn on notifications under **Settings**. If your passkey syncs through iCloud, just sign in.
4. **Mac and desktop browsers:** turn on notifications under **Settings**.

The push text never contains the tool or its arguments, only that something is waiting. Push messages travel through Apple, Google or Mozilla.

## 5. Connect an agent and try it

Set up the client as described in [clients.md](clients.md), then ask it: *“Call ask-echo with the text hello.”* The call waits, your phone rings, and after you approve it the agent gets its answer. `echo` runs without asking.

When that works, replace `demo` in `airlock.yaml` with your own servers: [configuration.md](configuration.md).

## Uninstall

```bash
./warden stop                                                          # keeps all data
docker compose --profile caddy --profile setup down --volumes          # deletes passkeys, rules and the log for good
```
