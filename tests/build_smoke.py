"""Public-source build and ARM64 regression; only disposable public test data."""
import base64
from pathlib import Path
import os
import struct
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from Crypto.PublicKey import RSA
import ziglang
from builder.build import build_adbd
from builder.auth_test import test_adbd


def main():
    root = Path(__file__).resolve().parents[1]
    (root / 'private').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=root / 'private') as tmp:
        tmp = Path(tmp)
        n = RSA.generate(2048).n
        raw = (struct.pack('<II', 64, (-pow(n, -1, 2**32)) % 2**32)
               + n.to_bytes(256, 'little') + pow(2, 4096, n).to_bytes(256, 'little')
               + struct.pack('<I', 65537))
        public = tmp / 'test.pub'
        public.write_bytes(base64.b64encode(raw) + b' disposable-ci-fixture\n')
        zig = Path(ziglang.__file__).parent / ('zig.exe' if os.name == 'nt' else 'zig')
        try:
            build_adbd(public, zig, tmp / 'build')
        except Exception:
            # Only disposable CI data live here; retain the actionable tool error.
            for name in ('source/patch-check.log', 'source/patch-apply.log', 'compile.log'):
                log = tmp / 'build' / name
                if log.exists():
                    print(name + ':\n' + log.read_text(encoding='utf-8', errors='replace')[-6000:])
            raise
        result = test_adbd(tmp / 'build/adbd', public)
        print('Public source build and %d ARM64 regression checks: PASS' % len(result['tests']))


if __name__ == '__main__':
    main()
