#!/usr/bin/env python3
"""生成发布签名钥：种子只写入你指定的文件（0600），公钥打印到屏幕。

用法：python3 tools/gen_release_key.py ~/release-seed.txt
然后把文件内容粘贴进 GitHub 仓库 secret MANIFEST_SIGNING_KEY，
删掉该文件，把公钥发给团队填进启动器。种子不要进聊天/仓库。
"""
import base64, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from publish_pack import ed25519_sign

def main():
    if len(sys.argv) != 2:
        print(__doc__); return 2
    seed = os.urandom(32)
    pub, _ = ed25519_sign(seed, b"")
    path = os.path.expanduser(sys.argv[1])
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as handle:
        handle.write(base64.b64encode(seed).decode() + "\n")
    print("seed written to %s (0600) - paste into GitHub secret "
          "MANIFEST_SIGNING_KEY, then delete the file" % path)
    print("public key (safe to share): %s" % base64.b64encode(pub).decode())
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
