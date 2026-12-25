// What the user decides about requests and the emergency stop. Whatever the outcome, the page loads the state again.
import { api, Failure } from './api.js';
import { ask, say, showError } from './messages.js';

const path = (r) => `/api/requests/${encodeURIComponent(r.id)}`;

// clearly turns “unknown” into a sentence about this decision.
async function clearly(answer) {
  try {
    return await answer;
  } catch (err) {
    if (err.code !== 'unknown') throw err;
    throw new Failure('No clear answer from Warden. It’s unclear whether your decision arrived. If the request is still listed, it did not.', 'unknown');
  }
}

export function createDecisions({ once, sent, stop, withPasskey, load }) {
  async function approve(r, level) {
    const what = { title: level.deny ? 'You deny and block this' : 'You approve this', sent: 'Approving …',
      facts: [...(r.login ? [['Website', r.login.website]] : [['Tool', r.tool]]), ...r.groups[0].facts.map((f) => [f.label, f.value]), ['Rule', level.label], ...(level.scope ? [['Scope', level.scope]] : [])] };
    await once(r.id, what, async (signal) => {
      say((await clearly(withPasskey(path(r), signal, { level: level.level, shown: r.shown }))).message);
    });
    load();
  }

  async function deny(r) {
    await once(r.id, null, async () => {
      sent();
      say((await clearly(api('POST', `${path(r)}/deny`))).message);
    });
    load();
  }

  async function halt() {
    if (!await ask('Trigger emergency stop?', 'All open requests are denied and all timed approvals revoked. After that nothing gets approved until you lift it with your passkey. It does not stop calls already running or tools that are always allowed.', 'Trigger emergency stop')) return;
    stop(true);
    say('Triggering emergency stop …');
    try {
      say((await api('POST', '/api/halt')).message);
    } catch (err) {
      showError(err.code === 'unknown' ? new Failure('No clear answer from Warden. The emergency stop may not be on. Try again.', 'unknown') : err);
    }
    load();
  }

  async function resume() {
    await once(null, { title: 'You approve this', facts: [['Action', 'Lift emergency stop'], ['Effect', 'Requests can be approved again.']] }, async (signal) => {
      say((await withPasskey('/api/resume', signal)).message);
    });
    load();
  }

  return { approve, deny, halt, resume };
}
