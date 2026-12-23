#!/usr/bin/env python3
"""Publish a new dashboard version.

  python3 tools/release.py incoming/skylight-dashboard-v127.html "What changed"
  python3 tools/release.py ~/Downloads/skylight-dashboard-v127.html "What changed"

A new build usually arrives unsigned in incoming/ (git pull first). incoming/ is outside docs/, so the
website never serves it, and the tablet ignores anything unsigned anyway.

It:
  1. runs the privacy check (tools/privacy_check.py): stops if the file holds anything personal or secret
  2. reads the version from the file (const APP_VERSION = 83;) and refuses to go backwards
  3. copies it to docs/dashboard-83.html
  4. signs it with tools/signing_key.pem and writes docs/manifest.json
  5. checks the signature with tools/public_key.txt, the same check the tablet does
  6. keeps only the newest 2 versions in docs/ (older ones are deleted)
  7. if the file came from incoming/, deletes it there (it now lives in docs/)

Then commit and push. The tablet picks it up on its next update check, or straight away from Settings → App & updates → Check for updates now.

Needs: pip install cryptography
"""
import base64, datetime, glob, hashlib, json, os, re, shutil, sys
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

here = os.path.dirname(os.path.abspath(__file__))
root = os.path.dirname(here)
site = os.path.join(root, 'docs')
KEEP = 2

if len(sys.argv) < 2:
    sys.exit(__doc__)
src, notes = sys.argv[1], (sys.argv[2] if len(sys.argv) > 2 else '')
data = open(src, 'rb').read()

# this repo is public: refuse anything personal or secret before signing
sys.path.insert(0, here)
import privacy_check
if privacy_check.main([src] + [os.path.join(site, 'pi', f) for f in ('install.sh', 'mutiny-kiosk.sh', 'mutiny_host.py')]):
    sys.exit(1)
m = re.search(rb'const APP_VERSION = (\d+);', data)
if not m:
    sys.exit('No "const APP_VERSION = N;" in that file. Is it a dashboard from v82 or later?')
version = int(m.group(1))

os.makedirs(site, exist_ok=True)
man_path = os.path.join(site, 'manifest.json')
if os.path.exists(man_path):
    old = json.load(open(man_path))
    if version <= int(old.get('version', 0)):
        sys.exit(f'docs/manifest.json already has v{old["version"]}. This file is v{version}: give new versions a higher number.')

key_path = os.path.join(here, 'signing_key.pem')
if not os.path.exists(key_path):
    sys.exit('No tools/signing_key.pem. Run tools/make_keys.py first (once).')
key = serialization.load_pem_private_key(open(key_path, 'rb').read(), password=None)
sig = key.sign(data, ec.ECDSA(hashes.SHA256()))

# the same check the tablet makes, with the public key the app was built with
pub_b64 = open(os.path.join(here, 'public_key.txt')).read().strip()
pub = serialization.load_der_public_key(base64.b64decode(pub_b64))
pub.verify(sig, data, ec.ECDSA(hashes.SHA256()))   # raises if the keys don't match

name = f'dashboard-{version}.html'
shutil.copyfile(src, os.path.join(site, name))
manifest = {
    'version': version, 'file': name, 'sha256': hashlib.sha256(data).hexdigest(), 'size': len(data),
    'sig': base64.b64encode(sig).decode(), 'notes': notes,
    'published': datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
}
tmp = man_path + '.tmp'
with open(tmp, 'w') as f:
    json.dump(manifest, f, indent=2)
os.replace(tmp, man_path)

# GitHub Pages: serve files as they are
open(os.path.join(site, '.nojekyll'), 'w').close()
# keep the newest few, so a tablet halfway through a download still finds its file
olds = sorted(glob.glob(os.path.join(site, 'dashboard-*.html')), key=lambda p: int(re.search(r'-(\d+)\.html$', p).group(1)))
for p in olds[:-KEEP]:
    os.remove(p)

# a build that came from incoming/ has been published: clear it from there
incoming = os.path.join(root, 'incoming')
if os.path.dirname(os.path.abspath(src)) == incoming:
    os.remove(src)
    if not os.listdir(incoming):
        os.rmdir(incoming)


print(f'Published v{version} ({len(data) / 1e6:.1f} MB), signed and checked.')
print('Now commit and push:  git add -A && git commit -m "Dashboard v%d" && git push' % version)
