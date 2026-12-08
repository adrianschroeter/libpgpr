#!/usr/bin/python3
"""Build seed corpora for the libpgpr fuzzers from armored key/signature files.
usage: make-seeds.py OUTDIR FILE..."""
import base64, os, re, sys, hashlib, itertools

out, files = sys.argv[1], sys.argv[2:]
for d in ('pubkey', 'signature', 'armor', 'merge'):
    os.makedirs(os.path.join(out, d), exist_ok=True)

def put(kind, data):
    name = hashlib.sha1(data).hexdigest()
    with open(os.path.join(out, kind, name), 'wb') as f:
        f.write(data)

BLOCK = re.compile(rb'-----BEGIN PGP (PUBLIC KEY BLOCK|SIGNATURE)-----\r?\n(.*?)-----END PGP \1-----', re.S)
keys = []
for path in files:
    raw = open(path, 'rb').read()
    if len(raw) > 200000:
        continue
    put('armor', raw)
    for m in BLOCK.finditer(raw):
        body = m.group(2).replace(b'\r', b'')
        # drop armor headers (up to the first empty line), then the CRC line
        if b'\n\n' in body:
            body = body.split(b'\n\n', 1)[1]
        lines = [l for l in body.split(b'\n') if l and not l.startswith(b'=')]
        try:
            data = base64.b64decode(b''.join(lines))
        except Exception:
            continue
        if m.group(1) == b'SIGNATURE':
            put('signature', data)
        else:
            keys.append(data)
            put('pubkey', b'\0' + data)
            put('pubkey', b'\1' + data)
# merge seeds: pairs of keys (all pairs of the first 40 keys keeps it small)
for a, b in itertools.islice(itertools.permutations(keys[:40], 2), 400):
    if len(a) < 65536:
        put('merge', bytes([len(a) >> 8, len(a) & 0xff, 1]) + a + b)
for a in keys:
    if len(a) < 65536:
        put('merge', bytes([len(a) >> 8, len(a) & 0xff, 0]) + a + a)
for d in ('pubkey', 'signature', 'armor', 'merge'):
    print(d, len(os.listdir(os.path.join(out, d))))
