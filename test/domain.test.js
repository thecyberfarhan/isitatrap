import { test } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeDomainFacts, lookupDomain } from '../src/domain.js';

const NOW = new Date('2026-12-15T00:00:00Z');
const all = { rdap: true, dns: true, archive: true };

test('a two-week-old domain with no mail setup and no history is flagged hard', () => {
  const { findings } = analyzeDomainFacts({ domain: 'acme-careers.xyz', registered: new Date('2026-12-01'), mx: [], spf: false, dmarc: false, firstArchived: null, lookups: all }, NOW);
  const ids = findings.map((f) => f.id);
  assert.ok(ids.includes('young'));
  assert.equal(findings.find((f) => f.id === 'young').severity, 'high');
  for (const id of ['nomx', 'nospf', 'nodmarc', 'noarchive', 'tld']) assert.ok(ids.includes(id), id);
});

test('an established domain produces no findings and some good notes', () => {
  const { findings, good } = analyzeDomainFacts({ domain: 'example.com', registered: new Date('1995-08-14'), mx: ['mail.example.com'], spf: true, dmarc: true, firstArchived: new Date('2002-01-20'), lookups: all }, NOW);
  assert.deepEqual(findings, []);
  assert.equal(good.length, 4);
});

test('lookups that failed never count as red flags', () => {
  const { findings } = analyzeDomainFacts({ domain: 'example.pk', registered: null, mx: [], spf: false, dmarc: false, firstArchived: null, lookups: { rdap: false, dns: false, archive: false } }, NOW);
  assert.deepEqual(findings, []);
});

test('free mail providers are called out instead of being "checked"', () => {
  const { findings } = analyzeDomainFacts({ domain: 'gmail.com', lookups: all }, NOW);
  assert.equal(findings[0].id, 'freemail-domain');
});

test('lookupDomain reads RDAP, DNS-over-HTTPS and Wayback answers', async () => {
  const fake = async (url) => {
    const body = url.includes('rdap.org') ? { events: [{ eventAction: 'registration', eventDate: '2020-03-01T00:00:00Z' }] }
      : url.includes('type=MX') ? { Answer: [{ data: '10 mx.acme.io.' }] }
        : url.includes('_dmarc') ? { Answer: [{ data: '"v=DMARC1; p=reject"' }] }
          : url.includes('type=TXT') ? { Answer: [{ data: '"v=spf1 include:_spf.google.com ~all"' }] }
            : { archived_snapshots: { closest: { timestamp: '20200405123456' } } };
    return { ok: true, status: 200, json: async () => body };
  };
  const { facts } = await lookupDomain('acme.io', fake);
  assert.equal(facts.registered.toISOString().slice(0, 10), '2020-03-01');
  assert.deepEqual(facts.mx, ['mx.acme.io']);
  assert.equal(facts.spf, true);
  assert.equal(facts.dmarc, true);
  assert.equal(facts.firstArchived.toISOString().slice(0, 10), '2020-04-05');
});

test('a registry with no RDAP (like .pk) is reported as unknown age, not an error', async () => {
  const fake = async (url) => (url.includes('rdap.org') ? { ok: false, status: 404 } : { ok: true, status: 200, json: async () => ({}) });
  const { facts, notes } = await lookupDomain('example.pk', fake);
  assert.equal(facts.lookups.rdap, false);
  assert.match(notes.join(' '), /age is unknown/);
});
