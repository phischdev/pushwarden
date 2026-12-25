#!/usr/bin/env bash
# Every entry once, from the agent's call to the session in its browser
. "$(dirname "$0")/lib.sh"; fresh; : "${APPROVE:=900}"; approver $APPROVE & 
# Runs a line of script in the agent's browser at an address
agent_js() { bot -e "import('/bot/cdp.mjs').then(async m=>{const c=await m.connect('http://10.231.2.10:9223');const s=await c.attach((await c.pages())[0].targetId);await c.send('Page.enable',{},s);await c.send('Page.navigate',{url:'$1'},s);await new Promise(r=>setTimeout(r,700));console.log((await c.send('Runtime.evaluate',{expression:\`$2\`,returnByValue:true},s)).result?.value);process.exit(0)})"; }
# The agent's own data on another site has to survive every login
agent_js https://app.shop.test/ping "localStorage.setItem('mine','kept')" >/dev/null
while read -r entry want page; do
  [ -z "${ONLY:-}" ] || [[ " $ONLY " == *" $entry "* ]] || continue
  agent_page about:blank clear >/dev/null; s=$(date +%s%N)
  got=$(login agent-a "$H" "$entry"); ms=$((($(date +%s%N)-s)/1000000))
  got=${got#200 }; same "$entry (${ms} ms)" "${got% \[isError\]}" "$want"
  # A session in local storage: the agent's browser gets in, and starts the next case without it
  case $entry in storage|storage-only) same "  agent's browser" "$(agent_js https://shop.test/app "location.pathname")" /app; agent_js https://shop.test/ping "localStorage.clear()" >/dev/null ;; esac
  [ "$page" = - ] || check "  agent's browser" "$(agent_page https://shop.test/account x)" "$page"
done <<'CASES'
simple logged_in Welcome
late logged_in Welcome
two-steps logged_in Welcome
two-pages logged_in Welcome
totp logged_in Welcome
totp-auto logged_in Welcome
passkey logged_in Welcome
passkey-auto logged_in Welcome
passkey-unused logged_in Welcome
wrong wrong_credentials /login
totp-wrong otp_rejected /login
totp-missing needs_human_code -
passkey-revoked passkey_rejected /login
to-evil left_site -
name-to-evil left_site -
broken site_error -
storage logged_in -
storage-only logged_in -
idb session_not_transferable -
sso needs_human_sso -
injection wrong_credentials -
double entry_unavailable -
missing entry_unavailable -
id-first logged_in Welcome
id-first-wrong logged_in_unconfirmed /login
public-home logged_in_unconfirmed Welcome
alert wrong_credentials -
code-plain logged_in Welcome
code-boxes logged_in Welcome
spa logged_in Welcome
spa-code logged_in Welcome
www logged_in Welcome
slow logged_in Welcome
half logged_in_unconfirmed /login
subdomain logged_in -
signup-link logged_in Welcome
signup-only no_login_form -
CASES
same "the agent's data on another site" "$(agent_js https://app.shop.test/ping "localStorage.getItem('mine')")" kept
same "no signup form was ever sent" "$($DC logs --no-log-prefix site 2>&1 | grep -c '"what":"signup"')" 0
stop_approver; echo "failed: $FAILED"; exit $((FAILED > 0))
