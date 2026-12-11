#!/usr/bin/env python3
"""Check a site's security headers and its domains' email DNS records.

Usage:
  python3 verify.py config PATH        # a _headers file or vercel.json
  python3 verify.py headers URL        # the live site, after deploy
  python3 verify.py mail DOMAIN [--dkim-selector NAME]
  python3 verify.py nomail DOMAIN      # a domain that sends no email
  python3 verify.py --self-test

Prints PASS, NOTE or FAIL for each check. Exits 0 when nothing failed,
1 when a check failed, and 2 on a usage or network error.
Standard library only (Python 3.9+). DNS lookups go over HTTPS to
Cloudflare's public resolver, so they work the same on every OS.
"""
import argparse
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

DOH = "https://cloudflare-dns.com/dns-query"
UA = "secure-site-baseline-verify/1.0"
MIN_HSTS = 31536000  # one year
CATCH_ALL_HEADERS = "/*"
CATCH_ALL_VERCEL = ("/(.*)", "/:path*")
WIDE_SOURCES = ("*", "http:", "https:", "data:")


# ---- headers ---------------------------------------------------------------

def parse_csp(value):
    """'a b; c d' -> {'a': ['b'], 'c': ['d']}. First directive wins, as in browsers."""
    out = {}
    for part in value.split(";"):
        tokens = part.split()
        if tokens and tokens[0].lower() not in out:
            out[tokens[0].lower()] = [t.lower() for t in tokens[1:]]
    return out


def check_headers(h):
    """h maps lowercased header names to values. Returns [(status, check, detail)]."""
    res = []

    hsts = h.get("strict-transport-security", "")
    m = re.search(r"max-age=(\d+)", hsts, re.I)
    if not m:
        res.append(("FAIL", "HSTS", "no Strict-Transport-Security header"))
    elif int(m.group(1)) < MIN_HSTS:
        res.append(("FAIL", "HSTS", "max-age=%s is under one year" % m.group(1)))
    else:
        res.append(("PASS", "HSTS", hsts))

    report_only = False
    csp_value = h.get("content-security-policy")
    if csp_value is None and "content-security-policy-report-only" in h:
        csp_value, report_only = h["content-security-policy-report-only"], True
    csp = parse_csp(csp_value) if csp_value else {}
    script = csp.get("script-src", csp.get("default-src"))
    if not csp_value:
        res.append(("FAIL", "CSP", "no Content-Security-Policy header"))
    elif script is None:
        res.append(("FAIL", "CSP", "no default-src or script-src directive"))
    elif "'unsafe-inline'" in script and not any(
        s.startswith(("'nonce-", "'sha")) for s in script
    ):
        res.append(("FAIL", "CSP", "script-src allows 'unsafe-inline'"))
    elif any(s in WIDE_SOURCES for s in script):
        res.append(("FAIL", "CSP", "script-src allows any origin"))
    elif report_only:
        res.append(("NOTE", "CSP", "Report-Only: violations are reported, not blocked"))
    else:
        res.append(("PASS", "CSP", csp_value))
    if "'unsafe-inline'" in csp.get("style-src", []):
        res.append(("NOTE", "CSP style-src", "allows 'unsafe-inline' (inline style attributes)"))

    xfo = h.get("x-frame-options", "").strip().lower()
    if "frame-ancestors" in csp and not report_only:
        res.append(("PASS", "Framing", "frame-ancestors " + " ".join(csp["frame-ancestors"])))
    elif xfo in ("deny", "sameorigin"):
        res.append(("PASS", "Framing", "X-Frame-Options " + xfo.upper()))
    else:
        res.append(("FAIL", "Framing", "no frame-ancestors and no X-Frame-Options"))

    if h.get("x-content-type-options", "").strip().lower() == "nosniff":
        res.append(("PASS", "nosniff", "X-Content-Type-Options: nosniff"))
    else:
        res.append(("FAIL", "nosniff", "no X-Content-Type-Options: nosniff"))

    rp = h.get("referrer-policy", "").strip().lower()
    if not rp:
        res.append(("FAIL", "Referrer", "no Referrer-Policy header"))
    elif "unsafe-url" in rp:
        res.append(("FAIL", "Referrer", "unsafe-url sends full URLs to other sites"))
    else:
        res.append(("PASS", "Referrer", rp))
    return res


def headers_from_headers_file(text):
    """Netlify and Cloudflare Pages _headers: the headers under the /* rule."""
    out, current = {}, None
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line[0].isspace():
            current = line.strip()
            continue
        if current == CATCH_ALL_HEADERS and ":" in line:
            name, _, value = line.strip().partition(":")
            name = name.strip().lower()
            # Both hosts join a repeated header with ", ".
            out[name] = out[name] + ", " + value.strip() if name in out else value.strip()
    return out


def headers_from_vercel_json(text):
    """vercel.json: the headers of the catch-all rule."""
    for rule in json.loads(text).get("headers", []):
        if rule.get("source") in CATCH_ALL_VERCEL:
            return {x["key"].lower(): x["value"] for x in rule.get("headers", [])}
    return {}


def fetch_headers(url):
    # shortcut: a header sent twice keeps one value; fine for this checklist.
    req = urllib.request.Request(url, headers={"user-agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return {k.lower(): v for k, v in r.headers.items()}
    except urllib.error.HTTPError as e:
        return {k.lower(): v for k, v in e.headers.items()}


# ---- DNS -------------------------------------------------------------------

def txt_value(data):
    """A TXT answer may arrive quoted and split: '"v=DMARC1; " "p=reject"'."""
    parts = re.findall(r'"((?:[^"\\]|\\.)*)"', data)
    return ("".join(parts) if parts else data).replace('\\"', '"')


def tags(record):
    out = {}
    for part in record.split(";"):
        key, _, value = part.partition("=")
        if key.strip():
            out[key.strip().lower()] = value.strip()
    return out


def check_spf(txts, sends_mail=True):
    spf = [t for t in txts if re.match(r"v=spf1(\s|$)", t.strip(), re.I)]
    if not spf:
        return [("FAIL", "SPF", "no v=spf1 TXT record on the domain")]
    if len(spf) > 1:
        return [("FAIL", "SPF", "%d SPF records; merge them into one" % len(spf))]
    rec = " ".join(spf[0].split())
    if not sends_mail:
        if rec.lower() == "v=spf1 -all":
            return [("PASS", "SPF", rec)]
        return [("FAIL", "SPF", "want v=spf1 -all, found: " + rec)]
    if any(t in ("all", "+all") for t in rec.lower().split()):
        return [("FAIL", "SPF", "+all lets anyone send as this domain: " + rec)]
    return [("PASS", "SPF", rec)]


def check_dmarc(txts, sends_mail=True):
    recs = [t for t in txts if re.match(r"v=dmarc1\s*(;|$)", t.strip(), re.I)]
    if not recs:
        return [("FAIL", "DMARC", "no v=DMARC1 TXT record at _dmarc")]
    if len(recs) > 1:
        return [("FAIL", "DMARC", "%d DMARC records; keep one" % len(recs))]
    t = tags(recs[0])
    p = t.get("p", "").lower()
    if not sends_mail:
        if p == "reject":
            return [("PASS", "DMARC", recs[0])]
        return [("FAIL", "DMARC", "want p=reject, found: " + recs[0])]
    if p not in ("none", "quarantine", "reject"):
        res = [("FAIL", "DMARC", "p= must be none, quarantine or reject: " + recs[0])]
    elif p == "none":
        res = [("NOTE", "DMARC", "p=none monitors only; move to quarantine, then reject, "
                "once the reports show only your own senders")]
    else:
        res = [("PASS", "DMARC", recs[0])]
    if "rua" not in t:
        res.append(("NOTE", "DMARC rua", "no rua= address, so nobody receives the reports"))
    return res


def check_dkim(txts, selector):
    recs = [tags(t) for t in txts if "p=" in t.replace(" ", "")]
    if not recs:
        return [("FAIL", "DKIM", "no key at %s._domainkey" % selector)]
    if not recs[0].get("p"):
        return [("FAIL", "DKIM", "the key at %s._domainkey is empty (revoked)" % selector)]
    return [("PASS", "DKIM", "key published at %s._domainkey" % selector)]


def check_null_mx(mx):
    if not mx:
        return [("NOTE", "MX", "no MX record; add 0 . (null MX) if the domain receives no mail")]
    if [m.split() for m in mx] == [["0", "."]]:
        return [("PASS", "MX", "0 . (null MX: accepts no mail)")]
    return [("NOTE", "MX", "MX %s: the domain receives mail, so keep its MX" % ", ".join(mx))]


def doh(name, rtype):
    q = urllib.parse.urlencode({"name": name, "type": rtype})
    req = urllib.request.Request(
        DOH + "?" + q, headers={"accept": "application/dns-json", "user-agent": UA}
    )
    with urllib.request.urlopen(req, timeout=15) as r:
        j = json.load(r)
    if j.get("Status") not in (0, 3):  # 3 = no such name, which means no record
        raise RuntimeError("DNS lookup failed (status %s) for %s %s" % (j.get("Status"), name, rtype))
    code = {"TXT": 16, "MX": 15}[rtype]
    return [a["data"] for a in j.get("Answer", []) if a.get("type") == code]


def txts(name):
    return [txt_value(d) for d in doh(name, "TXT")]


# ---- CLI -------------------------------------------------------------------

def report(results):
    for status, check, detail in results:
        print("%-5s %-14s %s" % (status, check, detail))
    return 1 if any(r[0] == "FAIL" for r in results) else 0


def self_test():
    good = {
        "strict-transport-security": "max-age=63072000",
        "content-security-policy": "default-src 'self'; script-src 'self' https://plausible.io; "
        "frame-ancestors 'none'; object-src 'none'",
        "x-content-type-options": "nosniff",
        "referrer-policy": "strict-origin-when-cross-origin",
        "x-frame-options": "DENY",
    }
    st = lambda res, check: [r[0] for r in res if r[1] == check]
    assert not [r for r in check_headers(good) if r[0] == "FAIL"], check_headers(good)

    bad = dict(good, **{"content-security-policy": "script-src 'self' 'unsafe-inline'"})
    assert st(check_headers(bad), "CSP") == ["FAIL"]
    nonce = dict(good, **{"content-security-policy": "script-src 'self' 'unsafe-inline' 'nonce-abc'"})
    assert st(check_headers(nonce), "CSP") == ["PASS"]
    wide = dict(good, **{"content-security-policy": "default-src *"})
    assert st(check_headers(wide), "CSP") == ["FAIL"]
    assert st(check_headers({}), "CSP") == ["FAIL"]
    assert st(check_headers(dict(good, **{"strict-transport-security": "max-age=300"})), "HSTS") == ["FAIL"]

    ro = {k: v for k, v in good.items() if k not in ("content-security-policy", "x-frame-options")}
    ro["content-security-policy-report-only"] = good["content-security-policy"]
    r = check_headers(ro)
    assert st(r, "CSP") == ["NOTE"] and st(r, "Framing") == ["FAIL"], r
    ro["x-frame-options"] = "DENY"
    assert st(check_headers(ro), "Framing") == ["PASS"]

    hf = "# site\n/*\n  X-Frame-Options: DENY\n  Referrer-Policy: no-referrer\n/admin/*\n  X-Robots-Tag: noindex\n"
    assert headers_from_headers_file(hf) == {"x-frame-options": "DENY", "referrer-policy": "no-referrer"}
    vj = '{"cleanUrls": true, "headers": [{"source": "/(.*)", "headers": [{"key": "X-Frame-Options", "value": "DENY"}]}]}'
    assert headers_from_vercel_json(vj) == {"x-frame-options": "DENY"}
    assert headers_from_vercel_json('{"cleanUrls": true}') == {}

    assert txt_value('"v=spf1 -all"') == "v=spf1 -all"
    assert txt_value('"v=DMARC1; " "p=reject"') == "v=DMARC1; p=reject"
    assert txt_value("v=spf1 -all") == "v=spf1 -all"

    assert check_spf(["v=spf1 include:_spf.google.com ~all"])[0][0] == "PASS"
    assert check_spf(["v=spf1 a ~all", "v=spf1 mx ~all"])[0][0] == "FAIL"
    assert check_spf(["v=spf1 +all"])[0][0] == "FAIL"
    assert check_spf(["google-site-verification=x"])[0][0] == "FAIL"
    assert check_spf(["v=spf1  -all"], sends_mail=False)[0][0] == "PASS"
    assert check_spf(["v=spf1 ~all"], sends_mail=False)[0][0] == "FAIL"

    ex = "v=DMARC1;p=reject;sp=reject;adkim=s;aspf=s"  # example.com's record
    assert check_dmarc([ex], sends_mail=False)[0][0] == "PASS"
    assert check_dmarc(["v=DMARC1; p=none"], sends_mail=False)[0][0] == "FAIL"
    assert [r[0] for r in check_dmarc(["v=DMARC1; p=none; rua=mailto:d@x.example"])] == ["NOTE"]
    assert [r[0] for r in check_dmarc(["v=DMARC1; p=quarantine; pct=10"])] == ["PASS", "NOTE"]
    assert check_dmarc([])[0][0] == "FAIL"

    assert check_dkim(["v=DKIM1; k=rsa; p=MIIBIjAN"], "google")[0][0] == "PASS"
    assert check_dkim(["v=DKIM1; p="], "google")[0][0] == "FAIL"
    assert check_dkim([], "google")[0][0] == "FAIL"

    assert check_null_mx(["0 ."])[0][0] == "PASS"
    assert check_null_mx(["1 smtp.google.com."])[0][0] == "NOTE"
    assert check_null_mx([])[0][0] == "NOTE"
    print("self-test: ok")
    return 0


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    if argv == ["--self-test"]:
        return self_test()
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("config").add_argument("path")
    sub.add_parser("headers").add_argument("url")
    m = sub.add_parser("mail")
    m.add_argument("domain")
    m.add_argument("--dkim-selector")
    sub.add_parser("nomail").add_argument("domain")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "config":
            with open(a.path, encoding="utf-8") as f:
                text = f.read()
            parse = headers_from_vercel_json if a.path.endswith(".json") else headers_from_headers_file
            h = parse(text)
            if not h:
                print("FAIL  config         no catch-all rule (/* in _headers, /(.*) in vercel.json)")
                return 1
            return report(check_headers(h))
        if a.cmd == "headers":
            if not a.url.startswith("https://"):
                print("usage: give the https:// URL; browsers ignore HSTS over http")
                return 2
            return report(check_headers(fetch_headers(a.url)))
        d = a.domain.strip().rstrip(".").lower()
        if a.cmd == "nomail":
            res = check_null_mx(doh(d, "MX")) + check_spf(txts(d), False) + check_dmarc(txts("_dmarc." + d), False)
        else:
            res = check_spf(txts(d)) + check_dmarc(txts("_dmarc." + d))
            if a.dkim_selector:
                res += check_dkim(txts("%s._domainkey.%s" % (a.dkim_selector, d)), a.dkim_selector)
        return report(res)
    except (OSError, ValueError, RuntimeError) as e:
        print("error: %s" % e)
        return 2


if __name__ == "__main__":
    sys.exit(main())
