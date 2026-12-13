"""Build USB-only RSA adbd from pinned public sources. Never contacts a device."""
import base64
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import shutil
import struct
import subprocess
import tarfile
import urllib.request

HERE = Path(__file__).resolve().parent
LOCK = json.loads((HERE / 'sources.json').read_text(encoding='utf-8'))


def sha(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as f:
        for data in iter(lambda: f.read(1024 * 1024), b''):
            h.update(data)
    return h.hexdigest()


def run(command, cwd=None, log=None):
    p = subprocess.run([str(x) for x in command], cwd=cwd,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=300)
    if log:
        Path(log).write_bytes(p.stdout)
    if p.returncode:
        raise ValueError('External tool failed; inspect the local build log')
    return p.stdout


def read_public_key(path):
    data = Path(path).read_bytes()
    if b'PRIVATE' in data or len(data) > 4096:
        raise ValueError('Supply only adbkey.pub, never a private key')
    try:
        raw = base64.b64decode(data.split()[0], validate=True)
        words, n0 = struct.unpack_from('<II', raw)
        n = int.from_bytes(raw[8:264], 'little')
        rr = int.from_bytes(raw[264:520], 'little')
        exponent = struct.unpack_from('<I', raw, 520)[0]
        if (len(raw) != 524 or words != 64 or n.bit_length() != 2048
                or not n & 1 or exponent != 65537
                or n0 != (-pow(n, -1, 2**32)) % 2**32
                or rr != pow(2, 4096, n)):
            raise ValueError()
    except (ValueError, IndexError, struct.error):
        raise ValueError('Invalid Android RSA-2048 public key (exponent 65537 required)') from None
    return raw


def download(url, expected):
    with urllib.request.urlopen(url, timeout=60) as response:
        data = response.read(8 * 1024 * 1024 + 1)
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError('Downloaded source checksum mismatch')
    return data


def prepare_sources(dest, archive=None, mincrypt=None):
    commit = LOCK['adbd_commit']
    if archive:
        data = Path(archive).read_bytes()
        if hashlib.sha256(data).hexdigest() != LOCK['adbd_archive_sha256']:
            raise ValueError('adbd source archive checksum mismatch')
    else:
        data = download('https://codeload.github.com/BigfootACA/adbd/tar.gz/' + commit,
                        LOCK['adbd_archive_sha256'])
    prefix = 'adbd-' + commit + '/'
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as archive_file:
        for member in archive_file.getmembers():
            if not member.isfile():
                continue
            if not member.name.startswith(prefix):
                raise ValueError('Unexpected archive layout')
            name = member.name[len(prefix):]
            rel = PurePosixPath(name)
            if rel.is_absolute() or '..' in rel.parts or '\\' in name or ':' in name:
                raise ValueError('Unsafe source archive path')
            target = dest / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open('xb') as f:
                f.write(archive_file.extractfile(member).read())
    for rel, expected in LOCK['mincrypt_files'].items():
        if mincrypt:
            data = (Path(mincrypt) / rel).read_bytes()
        else:
            with urllib.request.urlopen(
                'https://android.googlesource.com/platform/system/core/+/'
                + LOCK['mincrypt_commit'] + '/' + rel + '?format=TEXT', timeout=60
            ) as response:
                data = base64.b64decode(response.read(), validate=True)
        if hashlib.sha256(data).hexdigest() != expected:
            raise ValueError('libmincrypt source checksum mismatch: ' + rel)
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    # Normalize patch line endings even when extracted from a Windows ZIP checkout.
    patch = dest / 'local-capsule.patch'
    patch.write_text((HERE / 'adbd.patch').read_text(encoding='utf-8').rstrip('\n') + '\n',
                     encoding='utf-8', newline='\n')
    run(['git', 'apply', '--check', str(patch)], cwd=dest, log=dest / 'patch-check.log')
    run(['git', 'apply', str(patch)], cwd=dest, log=dest / 'patch-apply.log')


def build_adbd(public_key, zig, out, archive=None, mincrypt=None):
    raw = read_public_key(public_key)
    zig = Path(zig).resolve()
    if run([zig, 'version']).decode().strip() != LOCK['zig_version']:
        raise ValueError('Zig 0.13.0 is required for this build profile')
    out = Path(out).resolve()
    out.mkdir(parents=True, exist_ok=False)
    src = out / 'source'
    src.mkdir()
    prepare_sources(src, archive, mincrypt)
    # Store only the public key's binary data; the comment is intentionally discarded.
    (src / 'pin.h').write_text(
        '/* Generated from adbkey.pub. Never contains a private key. */\n'
        'static const RSAPublicKey trusted = {64, 0x%08x, {%s}, {%s}, 65537};\n' % (
            struct.unpack_from('<I', raw, 4)[0],
            ','.join('0x%08x' % x for x in struct.unpack_from('<64I', raw, 8)),
            ','.join('0x%08x' % x for x in struct.unpack_from('<64I', raw, 264))),
        encoding='ascii')
    files = sorted((src / 'src/adbd').glob('*.c'))
    files += sorted((src / 'src/libcutils').glob('*.c')) + [src / 'src/main.c']
    files += sorted((src / 'libmincrypt').glob('*.c'))
    binary = out / 'adbd'
    run([zig, 'cc', '-target', 'aarch64-linux-gnu.2.17', '-O2', '-fno-inline', '-fno-lto', '-g',
         '-fno-sanitize=all', '-ffunction-sections', '-fdata-sections', '-Wl,--gc-sections',
         '-no-pie', '-ffile-prefix-map=' + str(src) + '=/src', '-D_GNU_SOURCE',
         '-Isrc/include', '-Isrc/adbd', '-Iinclude', '-I.',
         '-Wno-int-to-pointer-cast', '-Wno-pointer-to-int-cast', *files, '-lpthread',
         '-o', binary], cwd=src, log=out / 'compile.log')
    from .elf import inspect
    elf = inspect(binary)
    forbidden = {'socket', 'listen', 'bind', 'connect', 'accept', 'accept4'}
    if (elf['architecture'] != 'EM_AARCH64'
            or elf['interpreter'] != '/lib/ld-linux-aarch64.so.1'
            or forbidden & {s for s, _ in elf['required']}):
        raise ValueError('Unexpected ELF architecture, interpreter or network imports')
    manifest = dict(adbd_sha256=sha(binary), public_key_sha256=hashlib.sha256(raw).hexdigest(),
                    adbd_commit=LOCK['adbd_commit'], mincrypt_commit=LOCK['mincrypt_commit'],
                    patch_sha256=sha(HERE / 'adbd.patch'), zig_version=LOCK['zig_version'],
                    usb_only=True, authentication='pinned RSA-2048', device_tested=False)
    (out / 'build.json').write_text(json.dumps(manifest, indent=2) + '\n', encoding='utf-8')
    shutil.copyfile(HERE.parent / 'THIRD_PARTY_NOTICES.md', out / 'THIRD_PARTY_NOTICES.md')
    return manifest
