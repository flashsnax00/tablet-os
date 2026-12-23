#!/usr/bin/env python3
"""Run once, on your own computer. Makes the key pair that proves an update came from you.

  signing_key.pem  PRIVATE. Stays on your computer. Never commit it, email it or paste it anywhere.
                   Back it up somewhere safe (a password manager's secure notes, or an encrypted drive):
                   without it you can't publish updates the tablet will accept.
  public_key.txt   Public. Copy its one line into app/src/main/res/values/update_config.xml (update_public_key).

Needs: pip install cryptography
"""
import base64, os, sys
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

here = os.path.dirname(os.path.abspath(__file__))
priv_path, pub_path = os.path.join(here, 'signing_key.pem'), os.path.join(here, 'public_key.txt')
if os.path.exists(priv_path):
    sys.exit('signing_key.pem already exists. Making a new one would lock out the app you already installed, so stopping.')
key = ec.generate_private_key(ec.SECP256R1())
pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
fd = os.open(priv_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, 'wb') as f:
    f.write(pem)
pub = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
with open(pub_path, 'w') as f:
    f.write(base64.b64encode(pub).decode() + '\n')
print('Made tools/signing_key.pem (keep private) and tools/public_key.txt.')
print('Next: put the line in public_key.txt into app/src/main/res/values/update_config.xml, then build the app.')
