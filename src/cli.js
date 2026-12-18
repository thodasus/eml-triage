import { readFile } from 'node:fs/promises';
import { parsedMessage } from './parse.js';
import { assess } from './assess.js';
import { toReport, toJson } from './report.js';

const USAGE = `eml-triage — triage a saved email offline

Usage
  eml-triage <file.eml> [options]
  cat message.eml | eml-triage [options]

Reads headers and body only. Nothing is fetched, resolved or opened, so this
is safe to run on a hostile message.

Checks
  SPF / DKIM / DMARC results, From vs Reply-To vs Return-Path mismatches,
  display-name spoofing, punycode and IP-literal links, userinfo links,
  dangerous attachment extensions, and links that leave the sender domain.

Options
  --json        JSON output for a ticketing system
  --no-defang   Show links as-is instead of hxxp / [.] form
  --help, -h    This help

Exit codes
  0  low risk      1  high risk      2  usage or input error
`;

export function parseArgs(argv) {
  const flags = {};
  const positional = [];
  for (const arg of argv) {
    if (arg === '-h' || arg === '--help') flags.help = true;
    else if (arg === '--json') flags.json = true;
    else if (arg === '--no-defang') flags['no-defang'] = true;
    else if (arg.startsWith('-')) throw Object.assign(new Error(`Unknown option ${arg}`), { code: 'USAGE' });
    else positional.push(arg);
  }
  return { flags, positional };
}

async function readStdin() {
  if (process.stdin.isTTY) return '';
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  return Buffer.concat(chunks).toString('utf8');
}

export async function main(argv = process.argv.slice(2)) {
  const { flags, positional } = parseArgs(argv);
  if (flags.help) {
    process.stdout.write(USAGE);
    return 0;
  }
  if (positional.length > 1) {
    process.stderr.write('Pass one .eml file. Use a loop for several.\n');
    return 2;
  }

  let raw;
  if (positional.length) {
    try {
      raw = await readFile(positional[0], 'utf8');
    } catch (err) {
      process.stderr.write(`Cannot read ${positional[0]}: ${err.code === 'ENOENT' ? 'no such file' : err.message}\n`);
      return 2;
    }
  } else {
    raw = await readStdin();
    if (!raw.trim()) {
      process.stderr.write('No input. Pass a .eml file or pipe a message in.\n');
      return 2;
    }
  }

  if (!/^from:|\nfrom:/i.test(raw) && !raw.includes(':')) {
    process.stderr.write('This does not look like an email: no headers found.\n');
    return 2;
  }

  const message = parsedMessage(raw);
  const assessment = assess({ message });
  const defang = !flags['no-defang'];

  process.stdout.write(`${flags.json ? toJson({ message, assessment }, { defang }) : toReport({ message, assessment }, { defang })}\n`);

  return assessment.verdict === 'high' ? 1 : 0;
}
