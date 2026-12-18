import test from 'node:test';
import assert from 'node:assert/strict';
import {
  splitMessage,
  parseHeaders,
  parseAddressList,
  registrableDomain,
  authResults,
  decodeQuotedPrintable,
  extractUrls,
  attachmentNames,
  parsedMessage,
} from '../src/parse.js';
import { assess } from '../src/assess.js';

const PHISH = `From: "Microsoft 365" <it-support@micros0ft-secure.com>
Reply-To: help@secure-billing.example
Return-Path: <bounce@spamhost.example>
Subject: Action required: verify your account
Date: Wed, 17 Dec 2026 10:00:00 +0000
Authentication-Results: mx.google.com;
       spf=fail smtp.mailfrom=micros0ft-secure.com;
       dkim=none;
       dmarc=fail header.from=micros0ft-secure.com
Content-Type: multipart/mixed; boundary="b1"

--b1
Content-Type: text/html

<p>Click <a href="http://login.micros0ft-secure.com/verify">here</a>
or <a href="https://xn--micros0ft-9ya.com/login">backup</a>
or <a href="http://185.220.101.4/px.gif">image</a></p>
--b1
Content-Type: application/pdf; name="invoice.pdf"
Content-Disposition: attachment; filename="invoice.pdf"

--
--b1
Content-Type: application/octet-stream; name="update.exe"
Content-Disposition: attachment; filename="update.exe"

--
--b1--
`;

const CLEAN = `From: Ops <ops@example.com>
Reply-To: Ops <ops@example.com>
Subject: Weekly report
Authentication-Results: mx.example.com; spf=pass; dkim=pass; dmarc=pass
Content-Type: text/plain

See https://example.com/reports for the numbers.
`;

test('folds multi-line headers instead of dropping them', () => {
  const { headerBlock } = splitMessage(PHISH);
  const headers = parseHeaders(headerBlock);
  assert.equal(headers['authentication-results'].length, 1);
  assert.match(headers['authentication-results'][0], /dmarc=fail/);
});

test('separates headers from body at the first blank line', () => {
  const { headerBlock, body } = splitMessage(CLEAN);
  assert.ok(headerBlock.startsWith('From:'));
  assert.ok(!headerBlock.includes('weekly'));
  assert.ok(body.includes('reports'));
});

test('splits an address list on commas outside quotes', () => {
  const list = parseAddressList('"Doe, Jane" <jane@example.com>, ops@example.org');
  assert.equal(list.length, 2);
  assert.equal(list[0].name, 'Doe, Jane');
  assert.equal(list[0].address, 'jane@example.com');
  assert.equal(list[1].address, 'ops@example.org');
});

test('registrableDomain reduces to the last two labels', () => {
  assert.equal(registrableDomain('mail.example.com'), 'example.com');
  assert.equal(registrableDomain('example.com'), 'example.com');
});

test('reads SPF, DKIM and DMARC verdicts', () => {
  const headers = parseHeaders(splitMessage(PHISH).headerBlock);
  const auth = authResults(headers);
  assert.equal(auth.spf, 'fail');
  assert.equal(auth.dkim, 'none');
  assert.equal(auth.dmarc, 'fail');
});

test('decodes quoted-printable so hidden URLs are still found', () => {
  const decoded = decodeQuotedPrintable('https://evil.example.com/=\nverify=3Fid=3D1');
  assert.equal(decoded, 'https://evil.example.com/verify?id=1');
  assert.deepEqual(extractUrls(decoded), ['https://evil.example.com/verify?id=1']);
});

test('finds attachment names in headers and MIME parts', () => {
  const { headerBlock, body } = splitMessage(PHISH);
  const names = attachmentNames(parseHeaders(headerBlock), body);
  assert.ok(names.includes('invoice.pdf'));
  assert.ok(names.includes('update.exe'));
});

test('a phishing message scores high with concrete reasons', () => {
  const message = parsedMessage(PHISH);
  const assessment = assess({ message });
  assert.equal(assessment.verdict, 'high');
  const ids = assessment.signals.map((s) => s.id);
  assert.ok(ids.includes('auth-dmarc'));
  assert.ok(ids.includes('reply-to-mismatch'));
  assert.ok(ids.includes('punycode-link'));
  assert.ok(ids.includes('ip-literal-link'));
  assert.ok(ids.includes('dangerous-attachment'));
});

test('a clean internal message stays low', () => {
  const assessment = assess({ message: parsedMessage(CLEAN) });
  assert.equal(assessment.verdict, 'low');
  assert.ok(!assessment.signals.some((s) => s.severity === 'high'));
});

test('display-name spoofing is caught even when the address is different', () => {
  const raw = `From: "billing@paypal.com" <collect@other-domain.example>
Subject: Invoice
Content-Type: text/plain

hello
`;
  const assessment = assess({ message: parsedMessage(raw) });
  assert.ok(assessment.signals.some((s) => s.id === 'display-name-spoof'));
});

test('userinfo links that hide the real host are flagged', () => {
  const raw = `From: Ops <ops@example.com>
Content-Type: text/plain

https://paypal.com@evil.example/login
`;
  const assessment = assess({ message: parsedMessage(raw) });
  assert.ok(assessment.signals.some((s) => s.id === 'userinfo-link'));
});
