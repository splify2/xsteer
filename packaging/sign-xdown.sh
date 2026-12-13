#!/bin/sh
set -eu
: "${XSTEER_UPDATE_KEY:?Нужен закрытый ключ Ed25519 в PEM}"
exec python3 - "$@" <<'PY'
import hashlib, os, re, subprocess, sys, tempfile
if len(sys.argv)!=4 or not re.fullmatch('[a-z0-9][a-z0-9_-]{1,62}',sys.argv[1]) or sys.argv[1].startswith('windows-'):
    sys.exit('sign-xdown.sh linux-amd64|s2p-имя-арх версия файл')
target=sys.argv[1].encode('ascii')
version=int(sys.argv[2])
if not 0<version<2**64:
    sys.exit('Нужен положительный номер сборки')
with open(sys.argv[3],'rb') as f:
    digest=hashlib.file_digest(f,'sha256').digest()
data=b'XSU1'+bytes([len(target)])+target+version.to_bytes(8,'big')+digest
with tempfile.NamedTemporaryFile() as f:
    f.write(data)
    f.flush()
    sig=subprocess.check_output(['openssl','pkeyutl','-sign','-rawin','-inkey',os.environ['XSTEER_UPDATE_KEY'],'-in',f.name])
if len(sig)!=64:
    sys.exit('Нужна подпись Ed25519')
sys.stdout.buffer.write(data+sig)
PY
