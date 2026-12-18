const URL_RE = /\bhttps?:\/\/[^\s<>"'`]+/gi;

/** Split a message into a header block and a body, normalising line endings. */
export function splitMessage(raw) {
  const text = String(raw ?? '').replace(/\r\n/g, '\n');
  const blank = text.indexOf('\n\n');
  if (blank === -1) return { headerBlock: text, body: '' };
  return { headerBlock: text.slice(0, blank), body: text.slice(blank + 2) };
}

/** Parse headers into lowercase keys with arrays of values, honouring folds. */
export function parseHeaders(headerBlock) {
  const headers = {};
  let current = null;
  for (const line of String(headerBlock).split('\n')) {
    if (/^[ \t]/.test(line)) {
      if (current && headers[current].length) {
        headers[current][headers[current].length - 1] += ` ${line.trim()}`;
      }
      continue;
    }
    const colon = line.indexOf(':');
    if (colon === -1) continue;
    current = line.slice(0, colon).trim().toLowerCase();
    const value = line.slice(colon + 1).trim();
    if (!headers[current]) headers[current] = [];
    headers[current].push(value);
  }
  return headers;
}

export function domainOf(address) {
  const text = String(address || '');
  const at = text.lastIndexOf('@');
  return at === -1 ? '' : text.slice(at + 1).toLowerCase().replace(/[>\s]+$/, '');
}

/**
 * Split an address list on commas that are outside quotes and angle brackets.
 * `"Doe, Jane" <jane@example.com>, ops@example.org` must yield two entries.
 */
export function parseAddressList(value) {
  const text = String(value || '');
  const parts = [];
  let buffer = '';
  let depth = 0;
  let quoted = false;

  for (const ch of text) {
    if (ch === '"') quoted = !quoted;
    if (!quoted) {
      if (ch === '<') depth += 1;
      else if (ch === '>') depth = Math.max(0, depth - 1);
      else if (ch === ',' && depth === 0) {
        parts.push(buffer);
        buffer = '';
        continue;
      }
    }
    buffer += ch;
  }
  if (buffer.trim()) parts.push(buffer);

  return parts
    .map((part) => {
      const angle = /<([^<>]+)>/.exec(part);
      const address = (angle ? angle[1] : part).trim().toLowerCase();
      const name = angle ? part.slice(0, angle.index).trim().replace(/^"|"$/g, '') : '';
      return { name, address, domain: domainOf(address) };
    })
    .filter((entry) => entry.address.includes('@'));
}

/** Good enough for triage; a full public-suffix list is deliberately avoided. */
export function registrableDomain(domain) {
  const parts = String(domain || '').toLowerCase().split('.').filter(Boolean);
  if (parts.length <= 2) return parts.join('.');
  return parts.slice(-2).join('.');
}

/** SPF / DKIM / DMARC verdicts from any Authentication-Results header. */
export function authResults(headers) {
  const raw = (headers['authentication-results'] || []).join('; ');
  const pick = (mechanism) => {
    const match = new RegExp(`\\b${mechanism}\\s*=\\s*([a-z-]+)`, 'i').exec(raw);
    return match ? match[1].toLowerCase() : null;
  };
  return { spf: pick('spf'), dkim: pick('dkim'), dmarc: pick('dmarc'), raw: raw || null };
}

export function receivedChain(headers) {
  return (headers.received || []).map((value) => ({
    from: /\bfrom\s+([^\s;]+)/i.exec(value)?.[1] || null,
    by: /\bby\s+([^\s;]+)/i.exec(value)?.[1] || null,
    ip: /\b(\d{1,3}(?:\.\d{1,3}){3})\b/.exec(value)?.[1] || null,
    raw: value.slice(0, 160),
  }));
}

/** Undo quoted-printable soft breaks and =XX escapes, which hide URLs. */
export function decodeQuotedPrintable(text) {
  return String(text)
    .replace(/=\n/g, '')
    .replace(/=([0-9A-F]{2})/gi, (_, hex) => String.fromCharCode(parseInt(hex, 16)));
}

export function extractUrls(body) {
  const decoded = decodeQuotedPrintable(String(body || ''));
  const urls = new Set();
  for (const match of decoded.matchAll(URL_RE)) {
    const url = match[0].replace(/[.,;:!?)\]]+$/, '');
    if (url.length > 6) urls.add(url);
  }
  return [...urls];
}

/** Attachment names come from headers and from MIME part headers in the body. */
export function attachmentNames(headers, body) {
  const names = new Set();
  const scan = (text) => {
    for (const match of String(text).matchAll(/filename\*?=\s*"?([^";\r\n]+)"?/gi)) {
      names.add(match[1].trim());
    }
    for (const match of String(text).matchAll(/\bname\*?=\s*"?([^";\r\n]+)"?/gi)) {
      names.add(match[1].trim());
    }
  };
  for (const value of headers['content-disposition'] || []) scan(value);
  for (const value of headers['content-type'] || []) scan(value);
  scan(body);

  return [...names].map((name) => name.replace(/^utf-8''/i, '')).filter((name) => name && name !== 'utf-8');
}

export function parsedMessage(raw) {
  const { headerBlock, body } = splitMessage(raw);
  const headers = parseHeaders(headerBlock);
  return {
    headers,
    body,
    subject: (headers.subject || [''])[0],
    date: (headers.date || [null])[0],
    from: parseAddressList((headers.from || [''])[0]),
    replyTo: parseAddressList((headers['reply-to'] || [''])[0]),
    returnPath: parseAddressList((headers['return-path'] || [''])[0]),
    auth: authResults(headers),
    received: receivedChain(headers),
    urls: extractUrls(body),
    attachments: attachmentNames(headers, body),
  };
}
