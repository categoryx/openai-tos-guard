# OpenAI ToS Guard

**Rules last checked against OpenAI's terms: 23 December 2026** (version 0.2.0)

> [!IMPORTANT]
> **Please read before use.** OpenAI ToS Guard is a free community tool from Valley PC. It is not legal advice. Valley PC is not affiliated with OpenAI, and this tool is not made, endorsed or checked by OpenAI. It looks for common warning signs, but it cannot catch everything, and a clean result does not mean a repo is safe or allowed. OpenAI can change its terms at any time. We review them regularly and update the rules as quickly as we reasonably can, but there will be times when the tool is behind. You use it at your own risk, and we accept no responsibility for any loss, account action or other problem that arises from using it or relying on its results. Always read OpenAI's current terms yourself before installing anything.

Check an unfamiliar repository before installing it. OpenAI ToS Guard reads code, configuration and instructions and highlights patterns worth reviewing against OpenAI’s terms. It does not decide whether a project breaches a contract.

## Install and scan

You need Python 3.9 or newer on macOS or Linux. There are no packages to install, accounts to connect or API keys to supply. Windows users can use WSL; native Windows is not supported by this version.

1. Download this tool into a trusted folder, separate from the repository you want to check: `git clone https://github.com/categoryx/openai-tos-guard`, or download the ZIP from that page and extract it.
2. Download the repository as a ZIP and extract it into another folder. Do not run its installer, setup scripts or commands first. Do not open it as a trusted editor workspace.
3. Open Terminal in the tool’s folder. Run the command below, replacing `../repository-to-check` with the folder you extracted. Keep the quotes if its name contains spaces.

```sh
python3 -B scanner.py "../repository-to-check"
```

For a structured report:

```sh
python3 -B scanner.py "../repository-to-check" --json
```

The scan itself is offline. It does not execute, import, install or modify the checked repository, follow its links, initialize submodules, or obey instructions found inside it. Run this trusted scanner by its own path; never run a scanner supplied by the untrusted repository. On a hostile machine, use an isolated account or disposable environment. Static scanning is not a sandbox for an actively changing filesystem.

## Read the result

Each warning names a relative file path, a line with a matching signal, the start of its five-line context window, a check ID, a short exact clause excerpt, source URL, date read and the question a human must review. Source lines are not printed, which reduces accidental credential disclosure. Filenames can still be sensitive; review reports before sharing.

- Exit `0`: no warning signs found in the files read, with no skipped entries. This is not approval or a guarantee.
- Exit `1`: warning signs found; read the findings and skipped-file list before proceeding.
- Exit `2`: target unavailable or scan incomplete with no findings. For JSON scan results, inspect `complete` and `skipped` even when exit is `1`.

A warning can come from a comment, an example, a test or a prohibition quoted in documentation. Negation is not understood. Check intent, implementation, authorization, region and contract before deciding. Do not remove safeguards or rewrite a project solely because a word matched.

The scanner looks for shared subscription backends, ChatGPT website extraction, account farming, shared logins, API key trade, competing-model training, safety bypass instructions, rate-limit evasion and account resale. Exact patterns and citations live in `rules.json`; no target-supplied configuration can alter them.

Official API applications, personal Codex sign-in and supported Sign in with ChatGPT use are not inherently prohibited. SIWC terms distinguish authorized user-controlled requests from pooling subscriptions or serving another user. Training checks require competing-model signals; the Services Agreement contains permitted exceptions, and applicability depends on the customer’s agreement and policy version. This tool is not a complete Usage Policies audit and does not check every harmful-content category.

## Our observations

We check AI tools on GitHub before we use them. These are patterns we have seen in those tools. We do not name the repos, projects or people involved: code changes, and naming one would be an accusation rather than an observation. Most of the tools we have checked so far were built around Claude, so this list describes the same patterns as they apply to ChatGPT and Codex.

- **Pretending to be the official app.** Code that copies an official client's name or headers so the provider's servers treat its requests as coming from that app. This tool has no dedicated check for it yet.
- **Reusing your subscription login.** Code that takes the ChatGPT or Codex login saved on your computer (for example `auth.json`) and uses it to power a different app or other people's requests.
- **Routing a subscription through someone else's proxy.** Tools that offer a ChatGPT plan as an "OpenAI-compatible API", often from a server you do not control.
- **Scraping chatgpt.com.** Robot browsers, or the site's private web endpoints called with your login cookie.
- **Pooling or rotating accounts and keys** to get past usage limits.

Often only one part of a tool has the problem, such as one optional provider, and the rest is fine. The scanner points to the file and line so you can judge for yourself.

## What gets skipped

Symbolic links, special files, binary and non-UTF-8 files, likely credential files (`.env`, `.env.*`, `auth.json`, `credentials.json`, private-key formats), dependency/build directories and Git history are skipped and reported. No Git ignore files are executed or interpreted. Archives are not unpacked. Files over 1 MiB are skipped. There is a 32 MiB content budget and 20,000 entry budget. One finding per rule per file is reported. A five-line window can miss behavior spread across files or longer distances. Encoded, generated, downloaded or deliberately disguised behavior may be missed. No clean scan proves that software is safe to install.

## Agent instructions

For Codex, read `skills/AGENTS.md` and add its instructions to your trusted agent workflow. Do not overwrite an existing AGENTS.md. For Claude Code, copy `skills/openai-tos-guard/` to the skills folder you use, then tell the agent where the trusted scanner lives. Review both files before installing them. This download does not modify your agent settings automatically.

## Watch terms weekly

From this tool’s folder, run:

```sh
python3 -B terms_watch.py
```

This separate script uses the network to fetch only the six fixed OpenAI policy URLs listed in `terms-baseline.json`. It does two things. First, it checks that every clause quoted in `rules.json`, including each regional variant, still appears word for word on its page (`QUOTE_FOUND` or `QUOTE_MISSING`). Second, it compares SHA-256 hashes of normalized main-page text, omitting scripts/styles and collapsing whitespace, and prints old/new hashes and `UNCHANGED`, `CHANGED`, `NO_BASELINE` or `FETCH_FAILED`. A fetch error is never treated as unchanged. Exit `0` means everything matched, `1` means a page changed, a quote is missing or a baseline is missing, `2` means at least one fetch failed. Page chrome inside the main element may still cause false alarms; hash changes do not identify a legal change.

Use your operating system’s scheduler to run it every Monday, or run it manually once a week. Configure the scheduler with the full interpreter and script locations from your own installation, its working folder, and a place to save standard output and errors. Find your interpreter with `command -v python3`. A scheduler has not been installed or tested by this package. Read the first scheduled run’s log before relying on it.

The watcher never accepts a new baseline or updates rules automatically. On a change, open the current pages, review the relevant clauses and applicability, revise citations and rules if required, then replace the relevant baseline hashes with the reviewed new hashes and record the review date. Keep the old version in your own version history. No diff algorithm can determine legal meaning.

## Check the tests

```sh
python3 -B -m unittest discover -s tests -v
```

Eight flagged fixture repositories and five clean controls are included. They are synthetic text examples, not functional abuse tools, and they name no real project. Tests also exercise citations (including regional variants), CLI exits, skips, symlinks, special files, budgets, read-only behavior, watcher outcomes and the word-for-word quote check.

## Sources and licence

All rules were read against live OpenAI pages on 18 December 2026 and re-checked word for word on 23 December 2026. See `RULES.md` for the check-to-clause table and `terms-baseline.json` for fetch hashes. The service-terms page is watched for context; its Codex section does not establish a blanket ban on subscription authentication.

**Which region each rule cites.** OpenAI publishes two consumer Terms of Use. The [Europe Terms of Use](https://openai.com/policies/eu-terms-of-use/) apply if you live in the EEA, Switzerland or the UK. The [Terms of Use](https://openai.com/policies/row-terms-of-use/) from OpenAI OpCo, LLC apply everywhere else, including the United States. Checks OAI002, OAI004 and OAI008 cite both and quote each one's own wording, because the wording differs slightly ("extracting" against "extract", "circumventing" against "circumvent"). The other checks cite pages that are not split by region as far as we found: the Services Agreement, the Usage Policies and the Sign in with ChatGPT terms. Negotiated business agreements and plan-specific documentation may differ. Check what applies to you.

MIT licence. Copyright 2026 Valley PC. The licence applies to this tool’s original code and documentation; quoted OpenAI text remains attributable to OpenAI.

> [!IMPORTANT]
> **Please read before use.** OpenAI ToS Guard is a free community tool from Valley PC. It is not legal advice. Valley PC is not affiliated with OpenAI, and this tool is not made, endorsed or checked by OpenAI. It looks for common warning signs, but it cannot catch everything, and a clean result does not mean a repo is safe or allowed. OpenAI can change its terms at any time. We review them regularly and update the rules as quickly as we reasonably can, but there will be times when the tool is behind. You use it at your own risk, and we accept no responsibility for any loss, account action or other problem that arises from using it or relying on its results. Always read OpenAI's current terms yourself before installing anything.
