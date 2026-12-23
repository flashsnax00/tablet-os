#!/usr/bin/env python3
"""Privacy check for anything published from this repo (it is public).

  python3 tools/privacy_check.py FILE [FILE ...]

Stops (exit 1) if a file contains something personal or secret:
  - email addresses, phone numbers, US street addresses
  - private calendar links, Google script web-app addresses, API keys, private keys
  - anything in the optional, local-only list tools/privacy_denylist.txt (never committed):
      one word or phrase per line, "near LAT,LON KM" to block coordinates within KM of a point,
      or "allow: TEXT" for an exact piece of text that is fine (e.g. a sports team that shares a listed word).
Pictures and fonts packed into the file (data: URIs) are skipped. Built-in surf breaks are public data and allowed.
release.py runs this automatically before it signs anything.
"""
import math, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
DENY = os.path.join(HERE, 'privacy_denylist.txt')
ALLOW_STREET = {'123 Main St'}                       # the Settings placeholder

RULES = [
    ('email address', re.compile(r'[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}'),
     lambda v: v.endswith('users.noreply.github.com')),
    ('phone number', re.compile(r'(?<![\w.])\(?\d{3}\)?[ .-]\d{3}[ .-]\d{4}(?![\w])'), None),
    ('street address', re.compile(r'\b\d{1,6}\s+(?:[NSEW]\.?\s+)?(?:[A-Z][a-z]+\s){1,3}(?:St|Street|Ave|Avenue|Rd|Road|Dr|Drive|Ln|Lane|Way|Ct|Court|Blvd|Boulevard|Pl|Place|Cir|Circle|Ter|Terrace|Pkwy|Hwy)\b'),
     lambda v: v in ALLOW_STREET),
    ('private calendar link', re.compile(r'calendar\.google\.com/calendar/ical/[^\s"\']+/private-[0-9a-f]+'), None),
    ('Google script address', re.compile(r'script\.google\.com/macros/s/[A-Za-z0-9_-]{20,}'), None),
    ('Google API key', re.compile(r'\bAIza[0-9A-Za-z_-]{35}\b'), None),
    ('private key', re.compile(r'-----BEGIN (?:EC |RSA )?PRIVATE KEY-----'), None),
]
COORD = re.compile(r'(-?\d{1,2}\.\d{3,})\s*,\s*(-?\d{1,3}\.\d{3,})')

def load_deny():
    words, points, allow = [], [], []
    if os.path.exists(DENY):
        for line in open(DENY, encoding='utf-8'):
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            if line.lower().startswith('allow:'):
                allow.append(line[6:].strip()); continue
            m = re.match(r'near\s+(-?[\d.]+)\s*,\s*(-?[\d.]+)\s+([\d.]+)', line, re.I)
            if m:
                points.append(tuple(map(float, m.groups())))
            else:
                words.append(line)
    return words, points, allow

def km(a, b, c, d):
    p = math.pi / 180
    h = math.sin((c - a) * p / 2) ** 2 + math.cos(a * p) * math.cos(c * p) * math.sin((d - b) * p / 2) ** 2
    return 12742 * math.asin(math.sqrt(h))

def check(path, words, points, allow=()):
    text = open(path, encoding='utf-8', errors='ignore').read()
    text = re.sub(r'data:[a-z]+/[\w.+-]+;base64,[A-Za-z0-9+/=]+', 'data:', text)   # packed pictures and fonts
    found = []
    for n, line in enumerate(text.split('\n'), 1):
        for a in allow:
            line = line.replace(a, '')
        surf = "tide: ['" in line                                                   # public surf-break table
        for label, rx, ok in RULES:
            for m in rx.finditer(line):
                if not (ok and ok(m.group(0))):
                    found.append((n, label, m.group(0)))
        for w in words:
            if re.search(r'(?<!\w)' + re.escape(w) + r'(?!\w)', line, re.I):
                found.append((n, 'listed word', w))
        if points and not surf:
            for m in COORD.finditer(line):
                la, lo = float(m.group(1)), float(m.group(2))
                if any(km(la, lo, a, b) <= r for a, b, r in points):
                    found.append((n, 'coordinates near a listed place', m.group(0)))
    return found

def main(paths):
    words, points, allow = load_deny()
    bad = 0
    for p in paths:
        for n, label, v in check(p, words, points, allow):
            bad += 1
            if bad <= 40:
                print(f'  {os.path.basename(p)} line {n}: {label}: {v[:80]}')
    if bad:
        print(f'Privacy check FAILED: {bad} item(s). Nothing was published.')
        return 1
    print(f'Privacy check passed ({len(paths)} file(s){", with your local list" if words or points else ""}).')
    return 0

if __name__ == '__main__':
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1:]))
