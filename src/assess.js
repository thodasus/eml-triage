import { registrableDomain } from './parse.js';

const DANGEROUS_EXT = new Set(['exe', 'scr', 'js', 'jse', 'vbs', 'vbe', 'hta', 'lnk', 'iso', 'img', 'bat', 'cmd', 'ps1', 'msi', 'jar', 'docm', 'xlsm', 'pptm']);
const ARCHIVE_EXT = new Set(['zip', 'rar', '7z', 'gz', 'tar', 'cab']);

const FAILING_AUTH = new Set(['fail', 'softfail', 'permerror', 'temperror']);

function extensionOf(name) {
  const base = String(name).toLowerCase().split(/[\\/]/).pop();
  const dot = base.lastIndexOf('.');
  return dot === -1 ? '' : base.slice(dot + 1);
}

function isIpHost(host) {
  return /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) || host.startsWith('[');
}

/**
 * Turn parsed message facts into a risk verdict. Pure and offline: nothing is
 * fetched, resolved or detonated.
 */
export function assess({ message }) {
  const signals = [];
  const add = (severity, id, text, detail = null) => signals.push({ severity, id, text, detail });

  const from = message.from?.[0] || null;
  const replyTo = message.replyTo?.[0] || null;
  const returnPath = message.returnPath?.[0] || null;
  const fromDomain = registrableDomain(from?.domain || '');

  for (const [mechanism, result] of [['spf', message.auth.spf], ['dkim', message.auth.dkim], ['dmarc', message.auth.dmarc]]) {
    if (result && FAILING_AUTH.has(result)) {
      add('high', `auth-${mechanism}`, `${mechanism.toUpperCase()} ${result}`);
    } else if (!result) {
      add('info', `auth-${mechanism}-missing`, `No ${mechanism.toUpperCase()} result in Authentication-Results`);
    }
  }

  if (replyTo && from && replyTo.domain && registrableDomain(replyTo.domain) !== fromDomain) {
    add('high', 'reply-to-mismatch', `Reply-To domain (${registrableDomain(replyTo.domain)}) differs from From (${fromDomain})`);
  }

  if (returnPath && from && returnPath.domain && registrableDomain(returnPath.domain) !== fromDomain) {
    add('medium', 'return-path-mismatch', `Return-Path domain (${registrableDomain(returnPath.domain)}) differs from From (${fromDomain})`);
  }

  // A display name containing an address that is not the real address.
  if (from?.name) {
    const embedded = /[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})/.exec(from.name);
    if (embedded && registrableDomain(embedded[1]) !== fromDomain) {
      add('high', 'display-name-spoof', `Display name claims ${embedded[1]} but the sender is ${fromDomain}`);
    }
  }

  for (const url of message.urls) {
    let parsed;
    try {
      parsed = new URL(url);
    } catch {
      add('medium', 'malformed-url', `Unparseable link: ${url.slice(0, 80)}`);
      continue;
    }
    const host = parsed.hostname.toLowerCase();

    if (host.startsWith('xn--') || host.includes('.xn--')) {
      add('high', 'punycode-link', `Punycode host hides its real name: ${host}`);
    }
    if (isIpHost(host)) {
      add('medium', 'ip-literal-link', `Link points at a raw IP address: ${host}`);
    }
    if (parsed.username || parsed.password) {
      add('high', 'userinfo-link', `Link embeds credentials or a fake host before "@": ${url.slice(0, 100)}`);
    }
    if (fromDomain && registrableDomain(host) !== fromDomain && !isIpHost(host)) {
      add('info', 'external-link', `Link leaves the sender domain: ${registrableDomain(host)}`);
    }
    if (parsed.protocol === 'http:') {
      add('info', 'plain-http-link', `Link is plain HTTP: ${host}`);
    }
  }

  const attachments = message.attachments || [];
  for (const name of attachments) {
    const ext = extensionOf(name);
    if (DANGEROUS_EXT.has(ext)) add('high', 'dangerous-attachment', `Executable or macro attachment: ${name}`);
    else if (ARCHIVE_EXT.has(ext)) add('medium', 'archive-attachment', `Archive attachment: ${name}`);
  }

  if (!message.auth.raw) add('info', 'no-auth-results', 'Message carries no Authentication-Results header (common for stored mail)');

  const score = signals.reduce((sum, signal) => sum + (signal.severity === 'high' ? 2 : signal.severity === 'medium' ? 1 : 0), 0);
  const verdict = score >= 3 ? 'high' : score >= 1 ? 'medium' : 'low';

  return { verdict, score, signals, fromDomain };
}
