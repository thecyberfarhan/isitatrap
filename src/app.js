// Wires the form to the three checks and renders the result. Everything pasted or fetched is
// rendered with textContent only, never as HTML.

import { analyzeMessage, extractIndicators, parseRepo, parseDomain } from './message.js';
import { lookupDomain, analyzeDomainFacts } from './domain.js';
import { scanRepo } from './repo.js';
import { verdict, sortFindings } from './verdict.js';
import { timedFetch } from './net.js';

const slowFetch = timedFetch(15000);

const $ = (id) => document.getElementById(id);
const form = $('form');
const msgEl = $('message');
const domainEl = $('domain');
const repoEl = $('repo');
const results = $('results');
const found = $('found');
const checkBtn = $('check');

const EXAMPLE = `Dear Candidate,

Congratulations! Based on your profile you have been directly selected for our Remote Cyber Security Internship (3 months, certificate + letter of experience). No interview is required.

To confirm your seat, please pay the one-time registration fee of PKR 3,500 within 24 hours. Only 20 seats are left.

After payment, send a copy of your CNIC and your bank account details to talenthunt.hr.desk@gmail.com and join our WhatsApp group for onboarding: https://chat.whatsapp.com/ExAmPlE

Regards,
HR Team, Global Talent Bridge`;

function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text != null) n.textContent = text;
  return n;
}

function renderFinding(f) {
  const li = el('li', `item ${f.severity}`);
  const head = el('div', 'head');
  head.append(el('span', `sev ${f.severity}`, f.severity === 'high' ? 'Red flag' : f.severity === 'medium' ? 'Warning' : 'Note'), el('span', 'title', f.title));
  li.append(head, el('p', 'why', f.why));
  if (f.file) li.append(el('p', 'file', f.file));
  if (f.evidence) li.append(el('p', 'ev', f.evidence));
  return li;
}

function section(title, sub) {
  const s = el('section', 'card section');
  s.append(el('h3', null, title));
  const subEl = el('p', 'sub', sub);
  s.append(subEl);
  const body = el('div');
  s.append(body);
  return { s, subEl, body };
}

function fill(body, { findings = [], good = [], notes = [], cleanText }) {
  body.replaceChildren();
  if (findings.length) {
    const ul = el('ul', 'list');
    for (const f of sortFindings(findings)) ul.append(renderFinding(f));
    body.append(ul);
  } else if (cleanText) body.append(el('p', 'none', cleanText));
  if (good.length) {
    const ul = el('ul', 'good');
    for (const g of good) ul.append(el('li', null, g));
    body.append(ul);
  }
  if (notes.length) {
    const ul = el('ul', 'notes');
    for (const n of notes) ul.append(el('li', null, n));
    body.append(ul);
  }
}

function loading(body, text) {
  const p = el('p', 'sub');
  p.append(el('span', 'spin'), document.createTextNode(text));
  body.replaceChildren(p);
}

function renderVerdict(box, all, pending) {
  const v = verdict(all);
  box.className = `verdict ${pending ? 'v-wait' : `v-${v.level}`}`;
  box.replaceChildren();
  if (pending) {
    const h = el('h2');
    h.append(el('span', 'spin'), document.createTextNode('Checking…'));
    box.append(h, el('p', null, 'Looking up the domain and reading the repo. This takes a few seconds.'));
    return;
  }
  box.append(el('h2', null, v.title), el('p', null, v.summary));
  const c = v.count;
  box.append(el('p', 'counts', `${c.high} red flag${c.high === 1 ? '' : 's'} · ${c.medium} warning${c.medium === 1 ? '' : 's'} · ${c.low} note${c.low === 1 ? '' : 's'}`));
}

function pickTargets(text) {
  const ind = extractIndicators(text);
  let domainInput = domainEl.value.trim();
  let repoInput = repoEl.value.trim();
  const auto = [];
  if (!domainInput) {
    // free mail senders are already flagged by the message check, so only a company domain gets looked up
    const d = ind.domains[0];
    if (d) { domainInput = d; auto.push(`domain ${d}`); }
  }
  if (!repoInput && ind.repos[0]) { repoInput = ind.repos[0]; auto.push(`repo ${ind.repos[0]}`); }
  return { domain: parseDomain(domainInput), domainRaw: domainInput, repo: parseRepo(repoInput), repoRaw: repoInput, auto };
}

let run = 0;

async function check(e) {
  e?.preventDefault();
  const text = msgEl.value;
  const t = pickTargets(text);
  if (!text.trim() && !t.domain && !t.repo) {
    found.hidden = false;
    found.textContent = 'Paste a message, a company email or website, or a GitHub repo first.';
    return;
  }
  const id = ++run;
  found.hidden = !t.auto.length;
  found.textContent = t.auto.length ? `Also checking the ${t.auto.join(' and the ')} found in the message.` : '';
  checkBtn.disabled = true;
  results.hidden = false;
  results.replaceChildren();

  const vbox = el('div', 'verdict v-wait');
  results.append(vbox);
  const all = [];

  if (text.trim()) {
    const msg = section('The message', 'Scam wording and pressure tactics.');
    const mf = analyzeMessage(text);
    all.push(...mf);
    fill(msg.body, { findings: mf, cleanText: 'No scam patterns in the wording.' });
    results.append(msg.s);
  }

  const jobs = [];
  if (t.domainRaw) {
    const dom = section('The domain', t.domain || t.domainRaw);
    results.append(dom.s);
    if (!t.domain) fill(dom.body, { notes: [`"${t.domainRaw}" does not look like a domain or email address.`] });
    else {
      loading(dom.body, 'Looking up registration, email setup and archive history…');
      jobs.push(lookupDomain(t.domain, slowFetch).then(({ facts, notes }) => {
        if (id !== run) return;
        const { findings, good } = analyzeDomainFacts(facts);
        all.push(...findings);
        fill(dom.body, { findings, good, notes, cleanText: 'Nothing suspicious about this domain.' });
      }).catch(() => fill(dom.body, { notes: ['The domain lookups failed. Check your connection and try again.'] })));
    }
  }

  if (t.repoRaw) {
    const rep = section('The repo', t.repo ? `github.com/${t.repo.owner}/${t.repo.repo}` : t.repoRaw);
    results.append(rep.s);
    if (!t.repo) fill(rep.body, { notes: [`"${t.repoRaw}" is not a GitHub repo link. Use github.com/owner/name.`] });
    else {
      loading(rep.body, 'Reading the files that run on open or install…');
      jobs.push(scanRepo(t.repo, slowFetch).then((r) => {
        if (id !== run) return;
        if (r.error) { fill(rep.body, { notes: [r.error] }); return; }
        all.push(...r.findings);
        rep.subEl.textContent = `${r.repo.full} · ${r.filesRead ? `read the ${r.filesRead} file${r.filesRead === 1 ? '' : 's'} (of ${r.totalFiles}) that can run on open or install` : `none of its ${r.totalFiles} files are the kind that run on open or install`}${r.truncated ? ' · very large repo, not every file was listed' : ''}`;
        fill(rep.body, { findings: r.findings, good: r.good, cleanText: 'Nothing in this repo runs on its own when you open or install it.' });
      }).catch(() => fill(rep.body, { notes: ['Could not reach GitHub. Check your connection and try again.'] })));
    }
  }

  renderVerdict(vbox, all, jobs.length > 0);
  await Promise.all(jobs);
  if (id !== run) return;
  renderVerdict(vbox, all, false);
  checkBtn.disabled = false;
  vbox.scrollIntoView({ behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth', block: 'start' });
}

form.addEventListener('submit', check);
const loadExample = () => {
  msgEl.value = EXAMPLE;
  domainEl.value = '';
  repoEl.value = '';
  check();
};
$('example').addEventListener('click', loadExample);
// ?example opens the page with the sample already checked, handy for sharing a demo link
if (new URLSearchParams(location.search).has('example')) loadExample();
$('clear').addEventListener('click', () => {
  run++;
  form.reset();
  results.hidden = true;
  results.replaceChildren();
  found.hidden = true;
  checkBtn.disabled = false;
  msgEl.focus();
});
