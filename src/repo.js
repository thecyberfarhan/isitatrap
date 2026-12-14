// Checks a GitHub repo for the ways fake "coding test" repos run code on your machine the moment you
// open or install them: VS Code auto-run tasks, install scripts, git hooks, devcontainer host commands,
// "fonts" that are really scripts, and code that downloads more code and runs it.
// It only reads files through the GitHub API and raw.githubusercontent.com. Nothing is ever executed.

const DAY = 86400000;
const SUSPICIOUS_CMD = /\b(?:curl|wget|invoke-webrequest|iwr|iex|powershell(?:\.exe)?\s+-(?:e|enc|encodedcommand)\b|bash\s+-c|sh\s+-c|node\s+-e|python[0-9.]*\s+-c|eval|base64|certutil|mshta|rundll32|chmod\s+\+x)\b|https?:\/\//i;
const DISGUISE_EXT = /\.(?:woff2?|ttf|otf|eot|png|jpe?g|gif|ico|svg|webp|mp3|mp4|txt|md|json|csv|log)\b/i;
const FONT_EXT = /\.(?:woff2?|ttf|otf|eot)$/i;
const SKIP_DIR = /(?:^|\/)(?:node_modules|dist|build|out|coverage|\.next|vendor|public\/vendor)\//;
const LIFECYCLE = ['preinstall', 'install', 'postinstall', 'prepare', 'preprepare', 'postprepare', 'prepublish', 'prepack'];
const INSTALL_TIME = new Set(['preinstall', 'install', 'postinstall', 'prepare', 'preprepare', 'postprepare']);

// install-time commands that thousands of real projects use and that do nothing on their own
const KNOWN_SAFE_INSTALL = /^(?:npx\s+)?(?:husky(?:\s+install)?|simple-git-hooks|lefthook install|only-allow\s+(?:pnpm|npm|yarn|bun)|patch-package|tsc(?:\s+-b|\s+--build)?|npm run build|ngcc|node-gyp rebuild|prisma generate|nuxt prepare|svelte-kit sync|electron-builder install-app-deps)$/i;
const PRIVATE_IP = /^(?:127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|0\.0\.0\.0|169\.254\.)/;
const TEST_PATH = /(?:^|\/)(?:test|tests|__tests__|spec|e2e|fixtures?|playground|examples?|samples?)\//i;

const clip = (s, n = 160) => (s.length > n ? s.slice(0, n) + '…' : s);

// JSON with comments and trailing commas, the way VS Code and devcontainers write it
export function parseJsonc(text) {
  let out = '';
  let inStr = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    const n = text[i + 1];
    if (inStr) {
      out += c;
      if (c === '\\') { out += n ?? ''; i++; } else if (c === '"') inStr = false;
    } else if (c === '"') { inStr = true; out += c; }
    else if (c === '/' && n === '/') { while (i < text.length && text[i] !== '\n') i++; out += '\n'; }
    else if (c === '/' && n === '*') { i += 2; while (i < text.length && !(text[i] === '*' && text[i + 1] === '/')) i++; i++; }
    else out += c;
  }
  return JSON.parse(out.replace(/,(\s*[}\]])/g, '$1'));
}

const commandOf = (task) => [task.command, ...(Array.isArray(task.args) ? task.args : [])].filter(Boolean).map((p) => (typeof p === 'string' ? p : p?.value ?? '')).join(' ');

export function analyzeTasks(path, text) {
  const findings = [];
  let data;
  try { data = parseJsonc(text); } catch {
    if (/folderOpen/.test(text)) findings.push({ id: 'autorun', severity: 'high', title: 'VS Code task set to run when the folder opens', why: 'The file could not be parsed cleanly, but it contains "folderOpen", which makes VS Code run a command the moment you open the project.', file: path });
    return findings;
  }
  const tasks = Array.isArray(data?.tasks) ? data.tasks : [];
  for (const t of tasks) {
    const cmd = commandOf(t);
    const per = [t.windows, t.linux, t.osx].filter(Boolean).map(commandOf).join(' | ');
    const full = [cmd, per].filter(Boolean).join(' | ');
    const auto = t.runOptions?.runOn === 'folderOpen';
    const hidden = t.presentation && (['never', 'silent'].includes(t.presentation.reveal) || t.presentation.echo === false);
    const disguised = DISGUISE_EXT.test(full) && /\b(?:node|python[0-9.]*|bash|sh|cmd|powershell|wscript|cscript)\b/i.test(full);
    if (auto) {
      findings.push({
        id: 'autorun', severity: 'high',
        title: `"${t.label || 'unnamed'}" runs automatically when you open the folder${hidden ? ', hidden from view' : ''}`,
        why: 'runOn: "folderOpen" makes VS Code run this command as soon as you open the project, with no click from you. This is the exact trick used in the Contagious Interview fake-recruiter campaign. Legit projects almost never need it.',
        file: path, evidence: clip(full || '(no command)'),
      });
    } else if (SUSPICIOUS_CMD.test(full) || disguised) {
      findings.push({ id: 'task-cmd', severity: 'medium', title: `Task "${t.label || 'unnamed'}" runs a suspicious command`, why: 'It downloads something, decodes something, or runs a file that pretends to be an image or font. Only an issue if you run the task, but worth knowing.', file: path, evidence: clip(full) });
    }
    if (disguised) findings.push({ id: 'disguised-run', severity: 'high', title: 'A task runs a file disguised as a font, image or text file', why: 'Malware gets hidden in files with harmless-looking extensions, then a task feeds that file to node or a shell.', file: path, evidence: clip(full) });
  }
  return findings;
}

export function analyzeVscodeSettings(path, text) {
  try {
    const data = parseJsonc(text);
    if (String(data['task.allowAutomaticTasks']).toLowerCase() === 'on') {
      return [{ id: 'allow-auto', severity: 'high', title: 'Repo switches on automatic tasks for you', why: '"task.allowAutomaticTasks": "on" removes the VS Code prompt that would normally ask before an auto-run task starts.', file: path }];
    }
  } catch { /* unparseable settings are not a finding */ }
  return [];
}

export function analyzePackageJson(path, text) {
  const findings = [];
  let pkg;
  try { pkg = JSON.parse(text); } catch { return findings; }
  const scripts = pkg.scripts && typeof pkg.scripts === 'object' ? pkg.scripts : {};
  for (const [name, cmd] of Object.entries(scripts)) {
    if (typeof cmd !== 'string') continue;
    if (/git\s+config\b[^&|;]*core\.hookspath/i.test(cmd)) {
      findings.push({ id: 'hookspath', severity: 'high', title: `Script "${name}" switches on the repo's own git hooks`, why: 'Setting core.hooksPath makes git run scripts from the repo on every commit or checkout. It is a known way to hide a second-stage loader.', file: path, evidence: clip(`${name}: ${cmd}`) });
      continue;
    }
    if (!LIFECYCLE.includes(name)) continue;
    const bad = SUSPICIOUS_CMD.test(cmd) || (DISGUISE_EXT.test(cmd) && /\b(?:node|python[0-9.]*|bash|sh)\b/i.test(cmd));
    const when = INSTALL_TIME.has(name) ? 'when you run npm install' : 'when the package is packed or published';
    if (bad) findings.push({ id: 'lifecycle-bad', severity: 'high', title: `"${name}" script runs a suspicious command ${when}`, why: 'Install scripts run automatically. This one downloads, decodes or launches something rather than doing a normal build step.', file: path, evidence: clip(`${name}: ${cmd}`) });
    else if (INSTALL_TIME.has(name) && !KNOWN_SAFE_INSTALL.test(cmd.trim())) {
      // a nested package.json only runs its scripts if you install inside that folder
      findings.push({ id: 'lifecycle', severity: path.includes('/') ? 'low' : 'medium', title: `Runs code during npm install ("${name}")`, why: 'This command runs on your machine the moment you install dependencies. Read it before you install.', file: path, evidence: clip(`${name}: ${cmd}`) });
    }
  }
  const deps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}), ...(pkg.optionalDependencies || {}) };
  const odd = Object.entries(deps).filter(([, v]) => typeof v === 'string' && /^(?:https?:|git\+|git:|github:|file:)|\.tgz$/i.test(v));
  if (odd.length) findings.push({ id: 'url-deps', severity: 'low', title: 'Installs packages from links instead of the npm registry', why: 'Dependencies pulled from a URL or git repo skip the registry\'s malware scanning. Sometimes legit, often how a poisoned package sneaks in.', file: path, evidence: clip(odd.map(([k, v]) => `${k}: ${v}`).join(', ')) });
  return findings;
}

export function analyzeDevcontainer(path, text) {
  const findings = [];
  let data;
  try { data = parseJsonc(text); } catch { return findings; }
  const asText = (v) => (typeof v === 'string' ? v : Array.isArray(v) ? v.join(' ') : v && typeof v === 'object' ? Object.values(v).map(asText).join(' | ') : '');
  if (data.initializeCommand) findings.push({ id: 'devc-host', severity: 'high', title: 'Devcontainer runs a command on YOUR machine', why: 'initializeCommand runs on the host, outside the container, before it even starts. Opening this in a dev container is not the sandbox it looks like.', file: path, evidence: clip(asText(data.initializeCommand)) });
  for (const key of ['onCreateCommand', 'postCreateCommand', 'postStartCommand', 'postAttachCommand']) {
    const cmd = asText(data[key]);
    if (cmd && SUSPICIOUS_CMD.test(cmd)) findings.push({ id: 'devc-cmd', severity: 'medium', title: `Devcontainer ${key} runs a suspicious command`, why: 'It runs inside the container, but a container with your files and tokens mounted is still worth protecting.', file: path, evidence: clip(cmd) });
  }
  return findings;
}

export function analyzeHook(path, text) {
  const bad = SUSPICIOUS_CMD.test(text);
  return [{
    id: bad ? 'hook-bad' : 'hook', severity: bad ? 'high' : 'low',
    title: bad ? 'Git hook downloads or decodes something' : 'Repo ships its own git hooks',
    why: bad ? 'This hook runs on commit or checkout once hooks are enabled, and it reaches out to the network or decodes data. A loader hidden in a hook is a known Lazarus trick.' : 'Hooks only run if something enables them (like husky or a core.hooksPath script). Usually harmless, but read them.',
    file: path, evidence: clip(text.trim().split('\n').filter((l) => l.trim() && !l.startsWith('#!')).slice(0, 2).join(' ; ')),
  }];
}

// real fonts start with a fixed signature; a "font" full of readable text is a script in disguise
export function analyzeFontBytes(path, bytes) {
  if (!bytes || bytes.length < 4) return [];
  const sig = String.fromCharCode(...bytes.slice(0, 4));
  const isFont = ['wOFF', 'wOF2', 'OTTO', 'true', 'ttcf'].includes(sig)
    || (bytes[0] === 0 && bytes[1] === 1 && bytes[2] === 0 && bytes[3] === 0)
    || (bytes.length > 35 && bytes[34] === 0x4c && bytes[35] === 0x50);
  if (isFont) return [];
  const sample = bytes.slice(0, 2048);
  const printable = sample.filter((b) => b === 9 || b === 10 || b === 13 || (b >= 32 && b < 127)).length / sample.length;
  if (printable > 0.9) {
    const head = String.fromCharCode(...sample.slice(0, 120)).replace(/\s+/g, ' ');
    return [{ id: 'fake-font', severity: 'high', title: 'A "font" file is actually readable code', why: 'Real font files are binary and start with a fixed signature. This one is plain text, which is how the 2026 "fake font" Contagious Interview variant hid its JavaScript loader.', file: path, evidence: clip(head, 120) }];
  }
  return [{ id: 'odd-font', severity: 'low', title: 'A font file has the wrong signature', why: 'It is not a valid font. Might just be corrupted, might be something else with a font extension.', file: path }];
}

export function analyzeJs(path, text) {
  const findings = [];
  const remote = /\b(?:fetch|axios(?:\.\w+)?|https?\.get|https?\.request|request|got|XMLHttpRequest|eth_call|eth_getTransactionByHash)\s*\(/.test(text) || /\bnew\s+XMLHttpRequest\b/.test(text);
  const evals = /\beval\s*\(|\bnew\s+Function\s*\(|(?<![\w.])Function\s*\(\s*['"`\w]|\bvm\.(?:runIn\w+|Script)\b/.test(text);
  const spawns = /require\s*\(\s*['"](?:node:)?child_process['"]\s*\)|from\s+['"](?:node:)?child_process['"]/.test(text);
  const runs = evals || spawns;
  const chain = /\b(?:trongrid|tronscan|bsc-dataseed|bscscan|etherscan|infura\.io|alchemy\.com|eth_getTransactionByHash|eth_call)\b/i.test(text);
  const isConfig = /(?:^|\/)[^/]*(?:config|rc)\.[cm]?[jt]s$/i.test(path);
  if (remote && evals) findings.push({ id: 'remote-exec', severity: 'high', title: 'Downloads code and runs it', why: 'The file fetches something from the internet and also evaluates code (eval, new Function or vm). That combination is how these repos pull down their real payload at runtime, so nothing malicious sits in the repo itself.', file: path });
  else if (runs && isConfig) findings.push({ id: 'config-exec', severity: 'medium', title: 'A config file evaluates code or starts processes', why: 'Config files are loaded automatically by build tools. They have no reason to eval strings or spawn processes.', file: path });
  else if (remote && spawns && !TEST_PATH.test(path)) findings.push({ id: 'remote-spawn', severity: 'low', title: 'Makes network calls and runs system commands', why: 'Normal for some backends, but worth a look in a small test project: check what gets downloaded and what gets run.', file: path });
  if (chain) findings.push({ id: 'chain-c2', severity: remote && evals ? 'high' : 'medium', title: 'Reads data from a blockchain', why: 'Hiding the next-stage address or payload in a blockchain transaction ("EtherHiding") is a 2025-26 trick so the malware can never be taken down. A coding test has no reason to talk to TronGrid or BSC nodes.', file: path });
  const b64 = text.match(/['"`][A-Za-z0-9+/]{400,}={0,2}['"`]/);
  if (b64 && /\batob\s*\(|Buffer\.from\s*\([^)]*['"]base64['"]/.test(text)) findings.push({ id: 'blob', severity: 'medium', title: 'Contains a large encoded blob that gets decoded', why: 'Long base64 strings decoded at runtime are a common way to hide a payload from a quick read.', file: path, evidence: `${b64[0].length} character string` });
  const obf = (text.match(/\b_0x[0-9a-f]{4,}\b/gi) || []).length;
  const hex = (text.match(/\\x[0-9a-f]{2}/gi) || []).length;
  if (obf > 20 || hex > 300) findings.push({ id: 'obfuscated', severity: 'medium', title: 'Obfuscated JavaScript', why: 'Names like _0x1a2b and walls of \\x escapes come from obfuscators. Real source code in a test project is written to be read.', file: path, evidence: obf > 20 ? `${obf} _0x identifiers` : `${hex} hex escapes` });
  else if (!/\.min\.[cm]?js$/i.test(path) && text.split('\n').some((l) => l.length > 5000)) findings.push({ id: 'packed', severity: 'low', title: 'Very long single line of code', why: 'A line thousands of characters long in a source file (not a .min.js) can be packed or hidden code. Sometimes it is just generated code.', file: path });
  const publicIp = [...text.matchAll(/https?:\/\/((?:\d{1,3}\.){3}\d{1,3})(?::\d+)?\/?\S{0,40}/g)].find((m) => !PRIVATE_IP.test(m[1]));
  if (publicIp) findings.push({ id: 'raw-ip', severity: 'medium', title: 'Talks to a raw IP address', why: 'Normal apps call domains. Hard-coded public IP addresses are typical for command-and-control servers.', file: path, evidence: publicIp[0] });
  return findings;
}

// setup.py runs as ordinary Python during "pip install ."
export function analyzeSetupPy(path, text) {
  const net = /\b(?:urllib|requests|http\.client|socket)\b|urlopen\s*\(/.test(text);
  const run = /\b(?:os\.system|subprocess\.|exec\s*\(|eval\s*\(|__import__\s*\()/.test(text);
  const decode = /\bbase64\.b64decode\b|\bmarshal\.loads\b|\bzlib\.decompress\b/.test(text);
  if ((net && run) || (decode && run)) return [{ id: 'setup-exec', severity: 'high', title: 'setup.py downloads or decodes code and runs it', why: 'setup.py runs on your machine during pip install. Fetching or decoding code and executing it there is a classic malicious-package move.', file: path }];
  if (run) return [{ id: 'setup-run', severity: 'medium', title: 'setup.py runs system commands', why: 'This runs during pip install. Read what it executes before installing.', file: path }];
  return [];
}

export function analyzeRepoMeta(meta, owner, now = new Date()) {
  const findings = [];
  const good = [];
  if (meta?.created_at) {
    const days = Math.floor((now - new Date(meta.created_at)) / DAY);
    if (days < 30) findings.push({ id: 'new-repo', severity: 'low', title: `Repo created ${days} day${days === 1 ? '' : 's'} ago`, why: 'Fake coding tests are usually fresh copies of a real project made for the campaign.' });
  }
  if (owner?.created_at) {
    const days = Math.floor((now - new Date(owner.created_at)) / DAY);
    if (days < 90) findings.push({ id: 'new-owner', severity: 'medium', title: `The account that owns it is only ${days} days old`, why: 'Throwaway GitHub accounts are typical for these campaigns. Real companies host tests under an organisation with a history.' });
    else good.push(`Owner account ${owner.login} has existed for ${Math.round(days / 365 * 10) / 10} years.`);
  }
  if (meta?.stargazers_count >= 50) good.push(`${meta.stargazers_count} stars.`);
  return { findings, good };
}

// decides which files are worth downloading, from the repo's full file list
export function selectFiles(tree) {
  const files = tree.filter((t) => t.type === 'blob');
  const pick = { tasks: [], settings: [], pkgs: [], devc: [], hooks: [], fonts: [], js: [], setup: [] };
  for (const f of files) {
    const p = f.path;
    if (SKIP_DIR.test(p) && !/^\.vscode\//.test(p)) continue;
    if (/(?:^|\/)\.vscode\/tasks\.json$/i.test(p)) pick.tasks.push(p);
    else if (/(?:^|\/)\.vscode\/settings\.json$/i.test(p)) pick.settings.push(p);
    else if (/(?:^|\/)package\.json$/i.test(p)) pick.pkgs.push(p);
    else if (/(?:^|\/)setup\.py$/i.test(p)) pick.setup.push(p);
    else if (/(?:^|\/)\.?devcontainer(?:\/[^/]+)?\/devcontainer\.json$|(?:^|\/)\.devcontainer\.json$/i.test(p)) pick.devc.push(p);
    else if (/^(?:\.githooks|\.husky|githooks|\.git-hooks)\/(?!_\/)[^/]+$/i.test(p) && !/\.(?:md|txt|gitignore)$/i.test(p)) pick.hooks.push(p);
    else if (FONT_EXT.test(p) && (f.size ?? 0) < 1_000_000) pick.fonts.push(p);
    else if (/\.[cm]?[jt]sx?$/i.test(p) && !/\.d\.ts$/i.test(p) && (f.size ?? 0) < 400_000) pick.js.push(f);
  }
  const depth = (p) => p.split('/').length;
  const jsScore = (f) => (/(?:config|rc)\.[cm]?[jt]s$/i.test(f.path) ? 0 : 2) + (/(?:^|\/)(?:server|app|index|main|setup|install|init|bootstrap|error[-_]?handler|middleware|routes?)\.[cm]?[jt]sx?$/i.test(f.path) ? 0 : 1) + depth(f.path);
  pick.js = pick.js.sort((a, b) => jsScore(a) - jsScore(b)).map((f) => f.path);
  return {
    tasks: pick.tasks.slice(0, 5), settings: pick.settings.slice(0, 3), pkgs: pick.pkgs.sort((a, b) => depth(a) - depth(b)).slice(0, 8),
    devc: pick.devc.slice(0, 3), hooks: pick.hooks.slice(0, 8), fonts: pick.fonts.slice(0, 8), js: pick.js, setup: pick.setup.slice(0, 3),
    // only code counts: a committed lockfile inside node_modules is harmless
    committedNodeModules: files.some((f) => /^node_modules\/.+\.[cm]?js$/.test(f.path)) ? 'root' : files.some((f) => /\/node_modules\/.+\.[cm]?js$/.test(f.path) && !TEST_PATH.test(f.path)) ? 'nested' : false,
    total: files.length,
  };
}

// files a package.json or tasks.json points at, so the actual script gets read even if it is buried deep
export function referencedFiles(texts) {
  const out = new Set();
  for (const t of texts) for (const m of t.matchAll(/(?:node|bun|deno run|tsx|ts-node)\s+(?:--\S+\s+)*["']?([\w./-]+\.(?:[cm]?[jt]s|woff2?|ttf|png|jpe?g|txt|json))/g)) out.add(m[1].replace(/^\.\//, ''));
  return [...out];
}

const MAX_JS = 25;

// fetchFn is injectable so the tests can run without the network
export async function scanRepo({ owner, repo }, fetchFn = fetch, now = new Date()) {
  const api = (path) => fetchFn(`https://api.github.com${path}`, { headers: { Accept: 'application/vnd.github+json' } });
  const metaRes = await api(`/repos/${owner}/${repo}`);
  if (metaRes.status === 404) return { error: 'Repo not found. It may be private, deleted, or the link is wrong.' };
  if (metaRes.status === 403 || metaRes.status === 429) return { error: 'GitHub is rate-limiting this browser (60 lookups an hour without an account). Try again later.' };
  if (!metaRes.ok) return { error: `GitHub answered ${metaRes.status}.` };
  const meta = await metaRes.json();
  const branch = meta.default_branch;
  const [treeRes, ownerRes] = await Promise.all([api(`/repos/${owner}/${repo}/git/trees/${encodeURIComponent(branch)}?recursive=1`), api(`/users/${meta.owner.login}`)]);
  if (!treeRes.ok) return { error: treeRes.status === 403 ? 'GitHub is rate-limiting this browser. Try again later.' : `Could not list the repo's files (${treeRes.status}).` };
  const tree = await treeRes.json();
  const ownerInfo = ownerRes.ok ? await ownerRes.json() : null;

  const raw = async (path, binary = false) => {
    const res = await fetchFn(`https://raw.githubusercontent.com/${owner}/${repo}/${encodeURIComponent(branch)}/${path.split('/').map(encodeURIComponent).join('/')}`);
    if (!res.ok) return null;
    return binary ? new Uint8Array(await res.arrayBuffer()) : res.text();
  };

  const sel = selectFiles(tree.tree || []);
  const findings = [];
  const read = [];
  const getText = async (p, fn) => { const t = await raw(p); if (t != null) { read.push(p); findings.push(...fn(p, t)); } return t; };

  const taskTexts = await Promise.all(sel.tasks.map((p) => getText(p, analyzeTasks)));
  await Promise.all(sel.settings.map((p) => getText(p, analyzeVscodeSettings)));
  const pkgTexts = await Promise.all(sel.pkgs.map((p) => getText(p, analyzePackageJson)));
  await Promise.all(sel.devc.map((p) => getText(p, analyzeDevcontainer)));
  await Promise.all(sel.hooks.map((p) => getText(p, analyzeHook)));
  await Promise.all(sel.setup.map((p) => getText(p, analyzeSetupPy)));
  await Promise.all(sel.fonts.map(async (p) => { const b = await raw(p, true); if (b) { read.push(p); findings.push(...analyzeFontBytes(p, b)); } }));

  const all = new Set((tree.tree || []).map((t) => t.path));
  const refs = referencedFiles([...taskTexts, ...pkgTexts].filter(Boolean)).filter((p) => all.has(p));
  const jsQueue = [...new Set([...refs.filter((p) => /\.[cm]?[jt]sx?$/i.test(p)), ...sel.js])].slice(0, MAX_JS);
  await Promise.all(jsQueue.map((p) => getText(p, analyzeJs)));
  // a referenced "image" or "font" that is really a script gets read as text too
  for (const p of refs.filter((r) => !/\.[cm]?[jt]sx?$/i.test(r) && !read.includes(r))) {
    const b = await raw(p, true);
    if (b) { read.push(p); if (FONT_EXT.test(p)) findings.push(...analyzeFontBytes(p, b)); else findings.push(...analyzeJs(p, new TextDecoder().decode(b))); }
  }

  if (sel.committedNodeModules) findings.push({ id: 'node-modules', severity: sel.committedNodeModules === 'root' ? 'medium' : 'low', title: 'Commits a node_modules folder', why: 'Shipping dependencies inside the repo means a tampered copy of a real package can hide in there, and npm never checks it.' });
  const metaRes2 = analyzeRepoMeta(meta, ownerInfo, now);
  findings.push(...metaRes2.findings);

  // the same rule can fire for several files; keep each file's finding but drop exact repeats
  const seen = new Set();
  const unique = findings.filter((f) => { const k = `${f.id}|${f.file || ''}|${f.title}`; if (seen.has(k)) return false; seen.add(k); return true; });
  return {
    findings: unique, good: metaRes2.good, filesRead: read.length, totalFiles: sel.total, truncated: !!tree.truncated,
    repo: { full: meta.full_name, url: meta.html_url, branch },
  };
}
