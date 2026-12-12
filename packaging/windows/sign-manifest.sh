#!/bin/sh
# PEM Ed25519 хранится вне дерева сборки. JSON пишется только после подписи.
set -eu
: "${XSTEER_UPDATE_KEY:?Задайте путь к закрытому ключу Ed25519 в PEM}"
exec python3 - "$@" <<'PY'
import base64, hashlib, json, os, subprocess, sys, tempfile
from urllib.parse import urlsplit

if len(sys.argv) != 5:
    sys.exit("sign-manifest.sh amd64|arm64 НОМЕР УСТАНОВЩИК URL")
arch, version, path, url = sys.argv[1:]
if arch not in ("amd64", "arm64") or not version.isdecimal() or not 0 < int(version) < 2**64:
    sys.exit("Проверьте архитектуру и номер сборки")
u = urlsplit(url)
if any(ord(c) < 33 for c in url) or (url and (u.scheme != "https" or not u.hostname or u.username is not None)):
    sys.exit("Нужен адрес HTTPS либо пустая строка для xdown")
key = os.environ["XSTEER_UPDATE_KEY"]
pub = subprocess.check_output(["openssl", "pkey", "-in", key, "-pubout", "-outform", "DER"])
if len(pub) != 44 or pub[:12].hex() != "302a300506032b6570032100":
    sys.exit("Нужен ключ Ed25519")
if os.getenv("UPDATE_PUBLIC_KEY") and base64.b64encode(pub[-32:]).decode() != os.environ["UPDATE_PUBLIC_KEY"]:
    sys.exit("Ключ не соответствует UPDATE_PUBLIC_KEY")
h = hashlib.sha256()
with open(path, "rb") as f:
    for block in iter(lambda: f.read(1 << 20), b""):
        h.update(block)
    if not 0 < f.tell() <= 1 << 30:
        sys.exit("Неверный размер установщика")
build = int(version)
with tempfile.NamedTemporaryFile() as msg:
    msg.write(f"xsteer/windows/v1\n{arch}\n{build}\n{h.hexdigest()}\n{url}\n".encode())
    msg.flush()
    sig = subprocess.check_output(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", msg.name])
data = json.dumps(dict(Arch=arch, Build=build, SHA256=h.hexdigest(), URL=url, Signature=base64.b64encode(sig).decode()))
if len(data) >= 8192:
    sys.exit("Слишком длинная ссылка")
print(data)
PY
