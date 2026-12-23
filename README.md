# Mutiny OS update channel

This repository only delivers updates to one Mutiny OS tablet (a Raspberry Pi). It holds nothing personal and no secrets.

```
docs/                 published by GitHub Pages
  manifest.json       newest version: file name, size, SHA-256 and signature
  dashboard-N.html    the signed dashboard (newest 2 only)
  pi/                 the Pi kit: installer, kiosk start script, local helper, public key
tools/
  release.py          signs and publishes a new version (runs the privacy check first)
  privacy_check.py    stops a release that contains anything personal or secret
  make_keys.py        made the signing key (run once, already done)
  public_key.txt      the public half of the signing key
```

**Updates are signed.** The tablet installs a file only if it carries a valid signature from the private signing key, which never leaves the owner's computer and is never committed. A changed or unsigned file is refused.

**Publishing a version** (on the owner's computer):
```
python3 tools/release.py ~/Downloads/skylight-dashboard-vN.html "What changed"
git add -A && git commit -m "Dashboard vN" && git push
```

The readable source, documentation and tests live in a separate private repository.
