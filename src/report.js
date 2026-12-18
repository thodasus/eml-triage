/** Defang a URL for safe pasting into a ticket. */
export function defangUrl(url) {
  return String(url)
    .replace(/^https:/i, 'hxxps:')
    .replace(/^http:/i, 'hxxp:')
    .replace(/\./g, '[.]');
}

function formatAddress(entry) {
  if (!entry) return '(missing)';
  return entry.name ? `"${entry.name}" <${entry.address}>` : entry.address;
}

export function toReport({ message, assessment }, { defang = true } = {}) {
  const from = message.from?.[0];
  const replyTo = message.replyTo?.[0];
  const urls = message.urls || [];
  const shown = (defang ? urls.map(defangUrl) : urls).slice(0, 3).join(', ');

  const lines = [];
  lines.push(`From        ${formatAddress(from)}`);
  if (replyTo) lines.push(`Reply-To    ${formatAddress(replyTo)}`);
  lines.push(`Subject     ${message.subject || '(none)'}`);
  lines.push(
    `Auth        SPF ${message.auth.spf || '?'} · DKIM ${message.auth.dkim || '?'} · DMARC ${message.auth.dmarc || '?'}`,
  );
  lines.push(`Links       ${urls.length}${shown ? `: ${shown}` : ''}`);
  if (message.attachments?.length) lines.push(`Attachments ${message.attachments.join(', ')}`);
  lines.push(`Verdict     ${assessment.verdict.toUpperCase()} (score ${assessment.score})`);
  lines.push('');
  lines.push('Signals');
  for (const signal of assessment.signals) {
    lines.push(`  ${signal.severity.toUpperCase().padEnd(6)} ${signal.text}`);
  }
  return lines.join('\n');
}

export function toJson({ message, assessment }, { defang = true } = {}) {
  const mapUrl = (url) => (defang ? defangUrl(url) : url);
  return JSON.stringify(
    {
      verdict: assessment.verdict,
      score: assessment.score,
      from: message.from?.[0]?.address ?? null,
      fromName: message.from?.[0]?.name ?? null,
      replyTo: message.replyTo?.[0]?.address ?? null,
      subject: message.subject || null,
      auth: { spf: message.auth.spf, dkim: message.auth.dkim, dmarc: message.auth.dmarc },
      urls: (message.urls || []).map(mapUrl),
      attachments: message.attachments || [],
      signals: assessment.signals,
    },
    null,
    2,
  );
}
