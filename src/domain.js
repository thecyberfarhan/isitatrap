// Checks the company domain behind a recruiter: how old it is, whether it is set up to send and
// receive real email, and how long the Internet Archive has known it. Only the domain name ever
// leaves the browser: to rdap.org, Cloudflare's public DNS and the Internet Archive.

import { FREE_MAIL } from './message.js';

const DAY = 86400000;
const CHEAP_TLDS = ['xyz', 'top', 'online', 'site', 'shop', 'icu', 'buzz', 'click', 'live', 'work', 'rest', 'cfd', 'sbs', 'lol', 'monster'];

const ageText = (days) => (days < 60 ? `${days} days` : days < 730 ? `${Math.round(days / 30)} months` : `${Math.round(days / 365)} years`);

// facts: { domain, registered, mx, spf, dmarc, firstArchived, lookups: {rdap, dns, archive} }
// dates are Date objects or null; lookups say which lookups actually answered
export function analyzeDomainFacts(facts, now = new Date()) {
  const findings = [];
  const good = [];
  const { domain } = facts;

  if (FREE_MAIL.includes(domain)) {
    findings.push({ id: 'freemail-domain', severity: 'medium', title: `${domain} is a free email provider`, why: 'Anyone can make an address there in a minute, so it says nothing about the company. Check the company\'s own website and contact them through it.' });
    return { findings, good };
  }

  if (domain.startsWith('xn--') || domain.includes('.xn--')) {
    findings.push({ id: 'punycode', severity: 'medium', title: 'Domain uses look-alike characters', why: 'Punycode domains can show letters from other alphabets that look like a real brand\'s name.' });
  }

  const tld = domain.split('.').pop();
  if (CHEAP_TLDS.includes(tld)) {
    findings.push({ id: 'tld', severity: 'low', title: `Cheap .${tld} domain`, why: 'These endings cost almost nothing to register and are popular for throwaway scam sites. Plenty of real sites use them too, so this only matters next to other flags.' });
  }

  if (facts.lookups?.rdap) {
    if (facts.registered) {
      const days = Math.floor((now - facts.registered) / DAY);
      if (days < 90) findings.push({ id: 'young', severity: 'high', title: `Domain registered only ${ageText(days)} ago`, why: 'Scam operations register fresh domains for each campaign. A company that is hiring has usually had its domain for years.', evidence: `Registered ${facts.registered.toISOString().slice(0, 10)}` });
      else if (days < 365) findings.push({ id: 'young', severity: 'medium', title: `Domain is less than a year old (${ageText(days)})`, why: 'Not proof of anything, but a new domain plus other flags is a pattern worth taking seriously.', evidence: `Registered ${facts.registered.toISOString().slice(0, 10)}` });
      else good.push(`Domain registered ${ageText(days)} ago (${facts.registered.toISOString().slice(0, 10)}).`);
    }
  }

  if (facts.lookups?.dns) {
    if (!facts.mx.length) findings.push({ id: 'nomx', severity: 'medium', title: 'Domain cannot receive email', why: 'It has no mail server (MX) records, so nobody can actually reply to an address at this domain. Real companies always have them.' });
    else good.push(`Receives email (${facts.mx.slice(0, 2).join(', ')}).`);
    if (!facts.spf) findings.push({ id: 'nospf', severity: 'low', title: 'No SPF record', why: 'SPF says which servers may send email for the domain. Without it, anyone can send mail that claims to come from it.' });
    if (!facts.dmarc) findings.push({ id: 'nodmarc', severity: 'low', title: 'No DMARC record', why: 'DMARC tells inboxes what to do with fake mail using the domain. Most established companies publish one.' });
    if (facts.spf && facts.dmarc) good.push('Publishes SPF and DMARC email protection.');
  }

  if (facts.lookups?.archive) {
    if (!facts.firstArchived) findings.push({ id: 'noarchive', severity: 'medium', title: 'The Internet Archive has never seen this site', why: 'Real companies leave years of history on the Wayback Machine. A site with none is either very new or not really in use.' });
    else {
      const days = Math.floor((now - facts.firstArchived) / DAY);
      if (days < 180) findings.push({ id: 'newarchive', severity: 'low', title: `First archived only ${ageText(days)} ago`, why: 'The site has very little public history.', evidence: `First snapshot ${facts.firstArchived.toISOString().slice(0, 10)}` });
      else good.push(`Archived by the Wayback Machine since ${facts.firstArchived.toISOString().slice(0, 10)}.`);
    }
  }

  return { findings, good };
}

const json = async (fetchFn, url, init) => {
  const res = await fetchFn(url, init);
  if (!res.ok) { const err = new Error(`HTTP ${res.status}`); err.status = res.status; throw err; }
  return res.json();
};

async function doh(fetchFn, name, type) {
  const data = await json(fetchFn, `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`, { headers: { accept: 'application/dns-json' } });
  return (data.Answer || []).map((a) => String(a.data));
}

// rdap.org forwards to the right registry but adds a hop that is often slow, so the biggest
// registries are asked directly; everything else goes through rdap.org
const RDAP_DIRECT = {
  com: (d) => `https://rdap.verisign.com/com/v1/domain/${d}`,
  net: (d) => `https://rdap.verisign.com/net/v1/domain/${d}`,
  org: (d) => `https://rdap.publicinterestregistry.org/rdap/domain/${d}`,
};
export const rdapUrl = (domain) => (RDAP_DIRECT[domain.split('.').pop()] || ((d) => `https://rdap.org/domain/${d}`))(encodeURIComponent(domain));

const waybackDate = (ts) => new Date(Date.UTC(+ts.slice(0, 4), +ts.slice(4, 6) - 1, +ts.slice(6, 8)));

// runs the three lookups in parallel; a lookup that fails is reported as unavailable, never as a red flag
export async function lookupDomain(domain, fetchFn = fetch) {
  const facts = { domain, registered: null, mx: [], spf: false, dmarc: false, firstArchived: null, lookups: { rdap: false, dns: false, archive: false } };
  const notes = [];
  if (FREE_MAIL.includes(domain)) return { facts, notes };

  await Promise.all([
    (async () => {
      try {
        const data = await json(fetchFn, rdapUrl(domain));
        const reg = (data.events || []).find((e) => e.eventAction === 'registration');
        facts.registered = reg ? new Date(reg.eventDate) : null;
        facts.lookups.rdap = true;
        if (!reg) notes.push('The registry did not publish a registration date.');
      } catch (e) {
        notes.push(e.status === 404 ? `No public registration record found for ${domain}: either the domain does not exist, or its registry (like .pk) does not publish one. The age is unknown.`
          : e.name === 'AbortError' ? 'The domain registry was too slow to answer, so the age is unknown. Try again in a minute.'
            : 'Could not look up when the domain was registered.');
      }
    })(),
    (async () => {
      try {
        const [mx, txt, dmarc] = await Promise.all([doh(fetchFn, domain, 'MX'), doh(fetchFn, domain, 'TXT'), doh(fetchFn, `_dmarc.${domain}`, 'TXT')]);
        facts.mx = mx.map((r) => r.split(/\s+/).pop().replace(/\.$/, '')).filter(Boolean);
        facts.spf = txt.some((t) => /v=spf1/i.test(t));
        facts.dmarc = dmarc.some((t) => /v=DMARC1/i.test(t));
        facts.lookups.dns = true;
      } catch {
        notes.push('Could not reach the DNS lookup.');
      }
    })(),
    (async () => {
      try {
        const data = await json(fetchFn, `https://archive.org/wayback/available?url=${encodeURIComponent(domain)}&timestamp=19960101`);
        const snap = data.archived_snapshots?.closest;
        facts.firstArchived = snap?.timestamp ? waybackDate(snap.timestamp) : null;
        facts.lookups.archive = true;
      } catch {
        notes.push('Could not reach the Internet Archive.');
      }
    })(),
  ]);
  return { facts, notes };
}
