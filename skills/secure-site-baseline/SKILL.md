---
name: secure-site-baseline
description: Use when shipping, handing over or hardening a small business or marketing website on Netlify, Vercel or Cloudflare Pages; when a client's email lands in spam; when a domain needs SPF, DKIM or DMARC records; when a parked or redirect-only domain needs anti-spoofing records; or when the user plans cold email or outreach to find clients.
license: MIT
metadata:
  author: Jared Smith
  version: "1.0"
---

# Secure site baseline

Four outputs for a small-business site before it goes to the client:
1. security headers, in the host's own config file
2. the exact DNS records for the client's email
3. the CAN-SPAM checklist, when outreach email is in play
4. a verify run

You write files in the site's repo and print DNS records as text. The user adds the records at their DNS host.

## Rules that override everything else

- **Never change DNS, deploy, or sign in to a host or mail account.** Records are text you print.
- **Give records, not reminders.** "Check that SPF, DKIM and DMARC exist" is not an output. Print each record: type, name, value.
- **Never write a DKIM value.** The mail provider generates the key. Tell the user where it comes from.
- **Never put `'unsafe-inline'` in `script-src`.** Move the inline code out instead (step 2).
- **One SPF record per domain.** If one exists, merge into it.

## Step 1: Ask once, in one message

Read the repo first: the host config (`netlify.toml`, `vercel.json`, `wrangler.toml`, `_headers`) and every page template. Then ask only for what the repo can't tell you:
1. The host, if no config file names it.
2. Every domain the client owns. For each one: does it send email, and through which services? Count the mailbox provider (Google Workspace, Microsoft 365), invoicing tools, form services and newsletter tools.
3. A mailbox the client reads, for DMARC reports.
4. Whether the user plans outreach email, texts or calls to find clients.

If a sender list stays unknown, stop that domain's DMARC at `p=none` and say why.

## Step 2: Security headers

**Build the CSP from what the pages load.** Search every template for `<script src`, `<link rel="stylesheet"`, `@import`, `url(`, `<iframe src`, `<form action`, `fetch(` and analytics snippets. Put each external origin under the directive that loads it:

| The page | Directive |
|---|---|
| loads a script | `script-src` |
| sends a request from a script (analytics beacon, fetch) | `connect-src` |
| loads a stylesheet / a font file / an image | `style-src` / `font-src` / `img-src` |
| embeds an iframe | `frame-src` |
| posts a form to another site | `form-action` |

Policy shape. Drop a directive whose only source would be `'self'` (`default-src` covers it), except `form-action`, `base-uri`, `object-src` and `frame-ancestors`, which keep theirs:

```
default-src 'self'; script-src 'self' ORIGINS;
style-src 'self' ORIGINS; font-src 'self' ORIGINS;
img-src 'self' data: ORIGINS; connect-src 'self' ORIGINS;
frame-src ORIGINS; form-action 'self' ORIGINS;
base-uri 'self'; object-src 'none';
frame-ancestors 'none'; upgrade-insecure-requests
```

Write it as one line in the config.

**Move inline code out.** Every inline `<script>` body goes into a `.js` file loaded with `defer`. Every `<style>` block goes into the stylesheet. Every `onclick=`-style attribute becomes an `addEventListener` call in the `.js` file. Then:
- If inline scripts remain that you can't move (a framework injects them), send the policy as `Content-Security-Policy-Report-Only` and tell the user it reports but does not block yet.
- If only `style="..."` attributes remain, add `'unsafe-inline'` to `style-src` and nowhere else.

**The other headers, every site:**

```
Strict-Transport-Security: max-age=63072000
X-Content-Type-Options: nosniff
Referrer-Policy: strict-origin-when-cross-origin
X-Frame-Options: DENY
```

HSTS gets no `includeSubDomains` and no `preload`. Both are hard to undo, and they break any subdomain still on plain HTTP. `X-Frame-Options` stays even with `frame-ancestors`, because a Report-Only policy does not block framing.

**Where it goes:**
- **Netlify, Cloudflare Pages:** a `_headers` file in the folder that ends up in the build output. That is the publish directory, or a static folder (such as `public/`) the build copies into it. A `_headers` file at the repo root is not read unless the root is the published folder. Cloudflare Pages allows 100 rules and 2,000 characters per line, and doesn't apply `_headers` to Pages Functions responses.
  ```
  /*
    Content-Security-Policy: <the policy>
    Strict-Transport-Security: max-age=63072000
    X-Content-Type-Options: nosniff
    Referrer-Policy: strict-origin-when-cross-origin
    X-Frame-Options: DENY
  ```
- **Vercel:** a `headers` rule with `"source": "/(.*)"` in `vercel.json`, holding one `{"key": ..., "value": ...}` object per header. Keep the file's other keys.
- **If the published folder is the repo root**, every file in the repo is served: config files, any `.env`, and `.claude/`. Tell the user, and suggest moving the site files (and `_headers`) into a `public/` folder that becomes the published folder.
- **Any other host:** say this skill doesn't cover it, and list the headers for the user to set there. Don't guess a config format.

Run `python3 scripts/verify.py config <the file you wrote>` (the script sits next to this file; on Windows use `py`). Fix every FAIL before moving on.

## Step 3: DNS records

Print one table per domain: Type, Name, Value. `@` means the domain itself.

**A domain that sends email:**

| Type | Name | Value |
|---|---|---|
| TXT | `@` | `v=spf1 <one include per sender> ~all` |
| TXT | from the provider | the DKIM key the mail provider generates |
| TXT | `_dmarc` | `v=DMARC1; p=none; rua=mailto:<reports mailbox>` |

- SPF: Google Workspace's include is `include:_spf.google.com`. For every other sender, take the include from that sender's own setup docs. If you can't find it, say so and leave it out. Never guess one.
- DKIM: the user generates the key in the mail provider's admin console, publishes the record it gives, then turns on signing there. Google Workspace's selector is `google` (so the name is `google._domainkey`), and signing starts with "Start authentication". A 2048-bit key won't fit a DNS host's 255-character TXT limit. Split it into quoted strings, or ask the DNS host whether longer TXT values work.
- DMARC rollout: print all three stages, each with the date to move on (Google's recommended rollout). Turn on SPF and DKIM at least 48 hours before DMARC.
  1. Today: `p=none` with `rua=`. Read the reports for one week.
  2. When the reports show only the client's own senders: `v=DMARC1; p=quarantine; pct=10; rua=mailto:<mailbox>`. Raise `pct` to 100 over the following weeks.
  3. Then: `v=DMARC1; p=reject; rua=mailto:<mailbox>`.
- Leave the domain's MX records alone.

**A domain that sends no email** (parked, redirect-only). These can go live today, since there is no real mail to break:

| Type | Name | Value |
|---|---|---|
| MX | `@` | `0 .` (priority 0, a single dot) |
| TXT | `@` | `v=spf1 -all` |
| TXT | `_dmarc` | `v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s` |

- Add the null MX only if the domain receives no mail either. If it does, or the DNS host rejects a lone `.`, skip that row.
- Leave the records that make the redirect work alone.

## Step 4: Outreach (only when the user mentions cold email, outreach, a newsletter or marketing email)

- Send outreach from a domain of the user's own, never the client's. A spam complaint there lands on the client's invoices.
- CAN-SPAM, from the FTC's compliance guide. It covers business-to-business email too ("The law makes no exception for business-to-business email"). Each email that breaks it can cost up to $53,088, the FTC's January 2024 inflation-adjusted figure:
  1. Don't use false or misleading header information.
  2. Don't use deceptive subject lines.
  3. Identify the message as an ad.
  4. Include a valid physical postal address.
  5. Tell recipients how to opt out.
  6. Honor opt-outs within 10 business days.
  7. Monitor what others do on your behalf.
- The checklist is US law. For recipients outside the US, check that country's rules first.
- Texts and calls fall under the TCPA (47 U.S.C. 227), not CAN-SPAM. It requires prior express consent for autodialed or prerecorded calls to cell numbers, with $500 per violation and up to three times that when willful. This skill doesn't cover it: tell the user to get legal advice before texting prospects.

## Step 5: Verify

```
python3 scripts/verify.py config <header file>
python3 scripts/verify.py headers https://<domain>
python3 scripts/verify.py mail <domain> --dkim-selector <selector>
python3 scripts/verify.py nomail <domain>
```

- Run `config` now.
- Run `headers` after the deploy. A preview URL works.
- Run `mail` and `nomail` after the user adds the records. Google Workspace's default DKIM selector is `google`.

Each check prints PASS, NOTE or FAIL. The script exits 1 on any FAIL. After the deploy, the user opens the site with the browser console open: every "Refused to load" line names the directive to widen.

## Report to the user

End with these parts, in this order:
1. Files written or changed, with paths.
2. The DNS tables, one per domain, plus the DMARC stages with dates.
3. What the user must do: paste the records, generate DKIM, open the console after the deploy, and anything you couldn't check.
4. The verify output from this session, pasted as printed.
5. The outreach checklist, only if outreach came up.
