# isitatrap

> Paste a job or internship offer and find out if it's a trap: scam wording, how old the
> company's domain is, and whether the "coding test" repo they sent runs code when you open it.

![JavaScript](https://img.shields.io/badge/-JavaScript-F7DF1E?style=flat-square&logo=javascript&logoColor=black)
![No dependencies](https://img.shields.io/badge/dependencies-none-444?style=flat-square)
![CI](https://github.com/thecyberfarhan/isitatrap/actions/workflows/tests.yml/badge.svg)
![License: MIT](https://img.shields.io/badge/license-MIT-444?style=flat-square)

**Use it here: [thecyberfarhan.github.io/isitatrap](https://thecyberfarhan.github.io/isitatrap/)** · [See an example result](https://thecyberfarhan.github.io/isitatrap/?example)

![A pay-to-join internship offer, checked: "Looks like a trap"](docs/screenshot-light.png)

## At a glance

| | |
| --- | --- |
| **Kind** | Original |
| **Status** | Active |
| **Language** | JavaScript (browser) |
| **Requires** | A browser. Node 20+ only to run the tests |
| **License** | MIT |
| **Scope** | Defensive: checks what someone sent you |
| **Skill area** | Threat analysis, phishing and malware triage |

## Why

Two things are hitting job seekers hard right now:

- **Fake offers.** In Monster's 2026 survey, 95% of job seekers had come across a suspicious offer, and 57% had been offered a job without a real interview. Pay-to-join internships, "registration fees" and WhatsApp-only hiring are everywhere.
- **Fake coding tests.** In the North Korean "Contagious Interview" campaign, a recruiter on LinkedIn sends a repo as a take-home test. Opening it in VS Code, or running `npm install`, quietly runs malware through `.vscode/tasks.json`, install scripts or git hooks.

The existing scanners for the second one are command-line tools for developers, and nothing checks the offer itself. This puts both in one page that anyone can use in ten seconds, without installing anything.

## What this shows

- Threat analysis of a real, current campaign: every repo rule maps to a technique documented in public Contagious Interview reports (auto-run tasks, disguised font loaders, git-hook loaders, blockchain-hosted payloads).
- Building for false positives, not just detections: tested against express, axios, vite, react, nest, svelte kit, husky and others, and tuned until none of them come out red.
- Privacy as a design constraint: no backend at all. The message never leaves the browser, and only a domain name or repo name is ever sent to public lookup services.

## Requirements

Any modern browser. To run the tests: Node.js 20 or newer. There are no dependencies.

## Install

Nothing to install: open [the page](https://thecyberfarhan.github.io/isitatrap/).

To run it locally:

```bash
git clone https://github.com/thecyberfarhan/isitatrap.git
cd isitatrap
python3 -m http.server 8077
```

Then open `http://localhost:8077`. It has to be served over HTTP, not opened as a file, because it uses JavaScript modules.

## Usage

1. Paste the recruiter's message or email into the big box.
2. Optionally add the company email or website, and the GitHub repo they sent. If the message already contains a company domain or a GitHub link, it gets picked up automatically.
3. Press **Check it**.

You get one verdict (**Looks like a trap**, **Be careful**, or **No red flags found**) and every finding behind it, with the exact text or file that triggered it.

## Options

| Input | What happens with it |
| --- | --- |
| Message | Checked against the scam patterns below, entirely in your browser |
| Company email or website | Domain age (RDAP), MX/SPF/DMARC (Cloudflare DNS-over-HTTPS), first Wayback Machine snapshot |
| GitHub repo | Repo and owner metadata plus the files that can run on their own, read through the GitHub API |
| `?example` in the URL | Opens the page with a sample scam already checked |

## What it checks

**The message:** fees to apply or join, task-scam wording ("like videos, earn commission"), crypto or gift-card payments, moving the chat to WhatsApp or Telegram, offers with no interview, early requests for ID or bank details, too-good pay, pressure deadlines, shortened links, generic greetings, free email senders, and requests to download or run code.

**The domain:** registered in the last 90 days (red) or the last year (warning), no mail server, no SPF or DMARC, never seen by the Internet Archive, look-alike punycode, and throwaway TLDs.

**The repo:**

| Trick | How it is caught |
| --- | --- |
| VS Code task with `runOn: folderOpen` | Parsed from `.vscode/tasks.json`, including hidden ones (`reveal: never`) |
| `task.allowAutomaticTasks: on` | Read from `.vscode/settings.json` |
| Install scripts (`preinstall`, `postinstall`, `prepare`) | Graded by what they run; downloads, decoders and disguised files are red |
| Git hooks and `core.hooksPath` | `.githooks/`, `.husky/` and scripts that switch hooks on |
| Devcontainer `initializeCommand` | Runs on the host, not in the container |
| "Fonts" that are really scripts | File signature check on `.woff`, `.woff2`, `.ttf`, `.otf`, `.eot` |
| Download-and-eval loaders | `fetch`/`axios`/`https.get` together with `eval`, `new Function` or `vm` |
| Blockchain-hosted payloads | Calls to TronGrid, BSC or Ethereum RPC from a project that has no reason to |
| Obfuscation and encoded blobs | `_0x` identifiers, hex-escape walls, large base64 strings that get decoded |
| Raw public IP addresses | Hard-coded C2-style URLs (localhost and private ranges ignored) |
| Committed `node_modules` code, `setup.py` that downloads and runs code | Listed from the repo tree and read |
| Brand-new repo or owner account | GitHub metadata |

Nothing from the repo is ever executed. Files are fetched as text and pattern-matched.

## Testing

```bash
node --test test/*.test.js
```

35 tests: scam and clean messages, domain facts (including failed lookups, which must never count as red flags), and repo fixtures shaped like published Contagious Interview samples with the payloads replaced by placeholders. `scanRepo` runs end to end against a fake GitHub, so the tests need no network.

The repo rules were also run against real, popular projects (express, axios, vite, react, nest, svelte kit, got, husky, requests). None of them come out red; the noisiest ones get a couple of low notes, such as a husky git hook.

## Limitations

- It matches known patterns. A scam that uses none of them, or a new malware trick, gets a green result. Green means "nothing matched", never "safe".
- Repo checks read the files that can run on their own plus up to 25 JavaScript files, not the whole repo. A payload buried deep in ordinary source code can be missed.
- Without a GitHub login, GitHub allows 60 lookups an hour per network; each repo check uses 3.
- Some registries, including .pk, do not publish registration dates over RDAP, so the domain age shows as unknown.
- English only for the message rules.

## Responsible use

This is a defensive tool: it checks messages and code that someone sent to you. If it flags a real campaign, report the profile to LinkedIn and the repo to GitHub (Report abuse on the repo page) so it gets taken down for everyone else.

## License

MIT, see [LICENSE](LICENSE).
