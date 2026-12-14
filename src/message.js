// Checks the text of a recruiter message for the patterns job and internship scams share.
// Pure functions: no network, no DOM, so the same code runs in the browser and in the tests.

export const FREE_MAIL = [
  'gmail.com', 'googlemail.com', 'yahoo.com', 'ymail.com', 'outlook.com', 'hotmail.com', 'live.com',
  'msn.com', 'aol.com', 'icloud.com', 'me.com', 'proton.me', 'protonmail.com', 'gmx.com', 'gmx.net',
  'mail.com', 'yandex.com', 'yandex.ru', 'zohomail.com', 'rediffmail.com', 'tutanota.com', 'mail.ru',
];

// sites a link to which says nothing about who sent the message
const PLATFORMS = [
  'linkedin.com', 'github.com', 'gitlab.com', 'bitbucket.org', 'google.com', 'meet.google.com',
  'forms.gle', 'docs.google.com', 'zoom.us', 'teams.microsoft.com', 'calendly.com', 'wa.me',
  't.me', 'whatsapp.com', 'youtube.com', 'youtu.be', 'facebook.com', 'instagram.com', 'x.com', 'twitter.com',
];

export const RULES = [
  {
    id: 'fee', severity: 'high', title: 'Asks you to pay',
    why: 'Real employers pay you, not the other way round. A fee to apply, register, train or "secure your seat" is the most common job and internship scam pattern. Some training programmes do charge openly; check who you are paying before you do.',
    patterns: [
      /\b(?:registration|processing|training|onboarding|enrol(?:l)?ment|joining|admission|security|verification|certificate|certification|kit|application|interview|background[- ]check|visa|seat|slot)\s+(?:fee|fees|charges?|deposit|cost)\b/i,
      /\b(?:pay|send|transfer|deposit)\b[^.\n]{0,40}(?:\bfee\b|\bdeposit\b|\bcharges?\b|\brs\.?\s?\d|\bpkr\b|\binr\b|₹|\$\s?\d|£\s?\d|€\s?\d|\busd\b|\busdt\b)/i,
      /\brefundable\b[^.\n]{0,30}\b(?:fee|deposit|amount)\b/i,
    ],
  },
  {
    id: 'task', severity: 'high', title: 'Task-scam wording',
    why: '"Like videos, rate products, earn a commission" jobs pay small amounts first, then ask for a deposit to unlock bigger tasks. The FTC says task scams were almost 40% of US job-scam reports in 2024.',
    patterns: [
      /\b(?:like|rate|review|subscribe to)\s+(?:youtube\s+|tiktok\s+)?(?:videos|posts|products|hotels|apps|movies)\b/i,
      /\b(?:daily|per[- ]task)\s+commissions?\b/i,
      /\bcomplete\s+(?:simple\s+|easy\s+)?(?:online\s+)?tasks\b/i,
      /\b(?:prepaid|recharge|top[- ]up)\b[^.\n]{0,30}\btasks?\b/i,
    ],
  },
  {
    id: 'crypto', severity: 'high', title: 'Crypto or gift-card payment',
    why: 'No real employer pays or charges you in crypto or gift cards. Both are chosen because they cannot be traced or reversed.',
    patterns: [/\b(?:usdt|bitcoin|btc|crypto(?:currency)?\s+wallet|binance|trc-?20|erc-?20|gift\s*cards?)\b/i],
  },
  {
    id: 'offplatform', severity: 'medium', title: 'Moves you to WhatsApp or Telegram',
    why: 'LinkedIn says 90% of the scam messages reported to it try to move the chat somewhere private, where nobody can flag them.',
    patterns: [/\b(?:whats\s?app|telegram|signal app|wechat)\b/i, /\b(?:wa\.me|t\.me|chat\.whatsapp\.com)\//i],
  },
  {
    id: 'nointerview', severity: 'medium', title: 'Hired without a real interview',
    why: 'An offer before anyone has actually talked to you is one of the most common fake-offer signs. In Monster\'s 2026 survey, 57% of job seekers had been offered a job without a real interview.',
    patterns: [
      /\bno\s+interview\b/i,
      /\bwithout\s+(?:an?\s+|any\s+)?interview\b/i,
      /\b(?:directly|instantly|automatically)\s+(?:been\s+)?(?:selected|hired|shortlisted)\b/i,
      /\binterview\b[^.\n]{0,30}\b(?:via|over|on)\s+(?:telegram|whatsapp|text|chat)\b/i,
    ],
  },
  {
    id: 'personal', severity: 'medium', title: 'Asks for ID or bank details early',
    why: 'ID card copies, passport scans and bank details before you have a contract are exactly what identity thieves collect.',
    patterns: [/\b(?:cnic|national id(?:entity)? card|passport (?:copy|scan|number)|bank (?:account|details|statement)|account number|iban|social security|ssn|aadhaa?r|pan card)\b/i],
  },
  {
    id: 'pay', severity: 'medium', title: 'Pay that sounds too good',
    why: 'Big money for little work, or "no experience needed", is the bait in most of these.',
    patterns: [
      /\bearn\b[^.\n]{0,25}\d[\d,.]*\s*k?\b[^.\n]{0,15}\b(?:per|a|\/)\s*(?:day|hour|week)\b/i,
      /\bno\s+(?:prior\s+)?(?:experience|skills?|qualifications?)\s+(?:is\s+)?(?:needed|required)\b/i,
    ],
  },
  {
    id: 'runcode', severity: 'medium', title: 'Wants you to download or run their code',
    why: 'Fake "coding tests" are how the North Korean Contagious Interview campaign infects developers: opening or installing the project runs malware. Put the repo link in the GitHub box so it gets checked before you open it.',
    patterns: [
      /\b(?:clone|download|run|install|open|set up|setup)\b[^.\n]{0,40}\b(?:repo(?:sitory)?|project|\.zip|codebase|assessment|test task|take[- ]home)\b/i,
      /\bnpm\s+(?:i|install|start|run)\b/i,
    ],
  },
  {
    id: 'urgency', severity: 'low', title: 'Pressure to act fast',
    why: 'Deadlines measured in hours are there to stop you checking.',
    patterns: [
      /\bwithin\s+(?:\d+|twenty[- ]four|forty[- ]eight)\s*(?:hours|hrs|h)\b/i,
      /\b(?:limited|only\s+\d+)\s+(?:seats|slots|positions|spots)\b/i,
      /\b(?:urgent(?:ly)?|immediately|asap|today only|last chance|act now)\b/i,
    ],
  },
  {
    id: 'shortlink', severity: 'low', title: 'Shortened links',
    why: 'A shortened link hides where it actually goes.',
    patterns: [/\b(?:bit\.ly|tinyurl\.com|cutt\.ly|rb\.gy|is\.gd|shorturl\.at|rebrand\.ly|tiny\.cc)\/\S+/i],
  },
  {
    id: 'generic', severity: 'low', title: 'Generic greeting',
    why: 'A message that never uses your name was probably sent to thousands of people.',
    patterns: [/\bdear\s+(?:candidate|applicant|sir\/madam|sir or madam|job seeker|user|friend|valued)\b/i],
  },
];

// a short excerpt around the match, so the result shows exactly what triggered it
function excerpt(text, index, length) {
  const start = Math.max(0, index - 40);
  const end = Math.min(text.length, index + length + 40);
  return (start > 0 ? '…' : '') + text.slice(start, end).replace(/\s+/g, ' ').trim() + (end < text.length ? '…' : '');
}

export function analyzeMessage(text) {
  const findings = [];
  if (!text || !text.trim()) return findings;
  for (const rule of RULES) {
    for (const re of rule.patterns) {
      const m = re.exec(text);
      if (m) {
        findings.push({ id: rule.id, severity: rule.severity, title: rule.title, why: rule.why, evidence: excerpt(text, m.index, m[0].length) });
        break;
      }
    }
  }
  const { emails } = extractIndicators(text);
  const free = emails.filter((e) => FREE_MAIL.includes(e.split('@')[1]));
  if (free.length) {
    findings.push({
      id: 'freemail', severity: 'medium', title: 'Uses a free email address',
      why: 'A company that is hiring usually emails from its own domain. A Gmail or Outlook address can be anyone, so check the company another way before going further.',
      evidence: free.join(', '),
    });
  }
  return findings;
}

const hostOf = (url) => {
  try { return new URL(url).hostname.toLowerCase().replace(/^www\./, ''); } catch { return null; }
};

export const isPlatform = (host) => PLATFORMS.some((p) => host === p || host.endsWith('.' + p));

// pulls out what the other checks need: email addresses, links, the domains behind them, and any GitHub repo
export function extractIndicators(text = '') {
  const emails = [...new Set((text.match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g) || []).map((e) => e.toLowerCase()))];
  const urls = [...new Set((text.match(/\bhttps?:\/\/[^\s<>"')\]]+/gi) || []).map((u) => u.replace(/[.,;:!?]+$/, '')))];
  const repos = [];
  for (const m of text.matchAll(/\b(?:https?:\/\/)?(?:www\.)?github\.com\/([A-Za-z0-9-]+)\/([A-Za-z0-9._-]+)/gi)) {
    const repo = `${m[1]}/${m[2].replace(/\.git$/, '')}`;
    if (!repos.includes(repo) && !['orgs', 'settings', 'topics', 'features', 'about'].includes(m[1].toLowerCase())) repos.push(repo);
  }
  const domains = [];
  for (const e of emails) {
    const d = e.split('@')[1];
    if (!FREE_MAIL.includes(d) && !domains.includes(d)) domains.push(d);
  }
  for (const u of urls) {
    const h = hostOf(u);
    if (h && !isPlatform(h) && !domains.includes(h)) domains.push(h);
  }
  return { emails, urls, domains, repos };
}

// accepts "owner/repo", a github.com URL, or a clone URL; returns {owner, repo} or null
export function parseRepo(input = '') {
  const s = input.trim();
  const m = /^(?:https?:\/\/)?(?:www\.)?github\.com\/([A-Za-z0-9-]+)\/([A-Za-z0-9._-]+?)(?:\.git)?(?:[/#?].*)?$/i.exec(s)
    || /^([A-Za-z0-9-]+)\/([A-Za-z0-9._-]+?)(?:\.git)?$/.exec(s);
  return m ? { owner: m[1], repo: m[2] } : null;
}

// accepts a domain, an email address or a URL; returns a bare lowercase domain or null
export function parseDomain(input = '') {
  let s = input.trim().toLowerCase();
  if (!s) return null;
  if (s.includes('@')) s = s.split('@').pop();
  if (/^https?:\/\//.test(s)) s = hostOf(s) || '';
  s = s.replace(/^www\./, '').replace(/[/?#].*$/, '').replace(/\.$/, '');
  return /^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(s) ? s : null;
}
