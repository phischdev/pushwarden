// autologin-mcp ships no types. Only what we call, taken from its source at 1.3.3 (commit 01a061d).
declare module 'autologin-mcp/dist/inpage.js' {
  export function autologinInpage(action: string, arg?: unknown): unknown;
}

declare module 'autologin-mcp/dist/store/match.js' {
  export interface RootUrl {
    host: string;
    port: number | null;
    wildcard: boolean;
  }
  export function parseRootUrl(input: string): { ok: true; root: RootUrl; normalized: string } | { ok: false; error: string };
}

declare module 'autologin-mcp/dist/login/engine.js' {
  import type { RootUrl } from 'autologin-mcp/dist/store/match.js';
  export interface PageLike {
    url(): string;
    run(action: string, arg?: unknown): Promise<unknown>;
    element(selector: string): Promise<{ focus(): Promise<void>; click(): Promise<void> } | null>;
    insertText(text: string): Promise<void>;
    press(key: string): Promise<void>;
    bringToFront(): Promise<void>;
  }
  export interface UsableProfile {
    name: string;
    key: string;
    url: string;
    root: RootUrl;
    username: string;
    password: string;
    autoLogin: boolean | null;
    selectors: { username?: string; password?: string; submit?: string; success?: string };
    problems: string[];
  }
  export interface LoginTiming {
    detectTimeoutMs: number;
    verifyTimeoutMs: number;
    pollMs: number;
    earlyFailAfterMs: number;
  }
  export function performLogin(page: PageLike, profile: UsableProfile, timing?: LoginTiming): Promise<{ status: string; reason?: string }>;
}
