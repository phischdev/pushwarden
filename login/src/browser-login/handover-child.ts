// Talks to the agent's browser. Knows the session only; may crash or be killed without harm. See handover.ts.
import { connect } from './browsers.ts';
import { look, type HandoverJob } from './handover.ts';
import { writeStorage } from './storage.ts';

process.once('message', (job: HandoverJob) => {
  void (async () => {
    const browser = await connect(job.browser);
    const context = browser.contexts()[0]; // the one the agent works in
    if (context === undefined) throw new Error('no context');
    const cdp = await browser.newBrowserCDPSession();
    await cdp.send('Storage.setCookies', { cookies: job.cookies });
    for (const origin of job.storage) await writeStorage(context, origin);
    const page = await context.newPage();
    // Close the tab before answering: the parent ends this process as soon as it has the answer.
    const sight = await look(page, job.target).finally(() => page.close().catch(() => undefined));
    process.send?.(sight);
  })().catch(() => process.exit(1));
});
