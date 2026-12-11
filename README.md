# Secure Site Baseline

A free skill for your coding agent that handles the security and email chores before you hand a small-business website to a client:
- writes the security headers into your host's own config file (Netlify, Vercel or Cloudflare Pages), including a Content-Security-Policy built from what your pages actually load
- prints the exact DNS records for the client's email: SPF, DKIM, and DMARC from monitoring up to reject, with dates
- prints the anti-spoofing records for domains that send no email, such as a parked or redirect-only domain
- gives you the CAN-SPAM checklist if you're emailing businesses to find clients
- checks all of it with one small script

It writes files in your repo and prints DNS records for you to add. It never changes DNS, deploys, or signs in anywhere.

## Install

Tell your agent: "Read the README at https://github.com/sublimecoder/secure-site-baseline and install it."

**Claude Code**

```
claude plugin marketplace add sublimecoder/secure-site-baseline
claude plugin install secure-site-baseline@secure-site-baseline
```

**Codex, Cursor, Gemini CLI, GitHub Copilot CLI and other agents** (uses the [skills](https://skills.sh) CLI)

```
npx skills add sublimecoder/secure-site-baseline
```

**Or by hand:** copy `skills/secure-site-baseline/` into your agent's skills folder. For Claude Code that's `~/.claude/skills/`, or `.claude/skills/` inside one project. If your host publishes the repo root as the site, use `~/.claude/skills/`, or the skill's files go online with your site. The check script needs Python 3.9 or later. On Windows, type `py` where this README says `python3`.

## Run it

In the site's repo, ask your agent:

> Run secure-site-baseline on this site before I hand it over.

It reads your host config and templates, then asks the few things it can't see:
- which domains the client owns
- which of them send email, and through which services
- where DMARC reports should go
- whether you plan any outreach

Then it writes the header config, prints the records, and runs the checks.

## The checks

```
python3 verify.py config public/_headers
python3 verify.py headers https://example.com
python3 verify.py mail example.com --dkim-selector google
python3 verify.py nomail example-parked.com
python3 verify.py --self-test
```

| Command | What it checks |
|---|---|
| `config` | Your `_headers` file or `vercel.json`, before you deploy. |
| `headers` | The live site, after you deploy. |
| `mail` | A domain that sends email: one SPF record, a DMARC record, and the DKIM key at that selector. |
| `nomail` | A domain that sends none: null MX, `v=spf1 -all`, DMARC `p=reject`. |
| `--self-test` | The script itself, offline. |

It prints PASS, NOTE or FAIL for each check and exits 1 on any FAIL. DNS lookups go over HTTPS to Cloudflare's public resolver (cloudflare-dns.com), so the domain names you check are sent there. Header checks fetch only the URL you give.

## What it won't do

- Change DNS, deploy, or touch your host or mail accounts.
- Write a DKIM key. Your mail provider generates it.
- Configure hosts other than Netlify, Vercel and Cloudflare Pages. For any other host it lists the headers and stops.
- Give legal advice. The CAN-SPAM list comes from the FTC's compliance guide and covers US email only.

## Why it exists

I wrote it alongside a post on whether selling websites built with Claude actually pays. Before writing it, I gave three fresh Claude Sonnet sessions a client site to "do whatever needs doing before handover", without mentioning security. All three added a few headers, but none added a Content-Security-Policy, and two skipped it because of the inline code. All three told me to confirm SPF, DKIM and DMARC on the client's main domain, and none gave a record for it. For the domain that sends no mail, one gave the SPF and DMARC records, and none added a null MX. Each of those gaps is a step in the skill.

If you want new posts by email, the signup is at [sublimecoding.com](https://sublimecoding.com/subscribe).

## License

MIT. See [LICENSE](LICENSE).
