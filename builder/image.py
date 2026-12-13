"""Prepare a new userdata file; never opens block devices or a USB transport."""
import json
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess

from .build import HERE, LOCK, read_public_key, sha
from .elf import audit, inspect
from .ext2 import Ext2


def extract_stock(image, sevenzip, out):
    image = Path(image).resolve()
    sevenzip = Path(sevenzip).resolve()
    if not image.is_file():
        raise ValueError('Supply a regular stock system image')
    out = Path(out).resolve()
    out.mkdir(parents=True, exist_ok=False)
    def extract(path):
        p = subprocess.run([str(sevenzip), 'x', '-so', str(image), path],
                           capture_output=True, timeout=120)
        if p.returncode or not p.stdout:
            raise ValueError('Cannot extract required stock file: ' + path)
        return p.stdout
    devinfo = extract('usr/bin/devinfo')
    from hashlib import sha256
    profile = next((p for p in LOCK['stock_profiles']
                    if p['usr/bin/devinfo'] == sha256(devinfo).hexdigest()), None)
    if profile is None:
        raise ValueError('Unsupported system image: devinfo does not match Mini-4 profile')
    paths = sorted(set(profile) | {'lib/ld-2.26.so', 'lib/libc-2.26.so',
                                 'lib/libpthread-2.26.so'})
    for path in paths:
        data = devinfo if path == 'usr/bin/devinfo' else extract(path)
        if path in profile and sha256(data).hexdigest() != profile[path]:
            raise ValueError('Stock boot file checksum mismatch: ' + path)
        target = out / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    stock_profile(out)
    return {'status': 'stock profile extracted and verified', 'files': len(paths)}


def stock_profile(base):
    base = Path(base).resolve()
    for profile in LOCK['stock_profiles']:
        if all((base / p).is_file() and sha(base / p) == h for p, h in profile.items()):
            names = {p.name for p in (base / 'etc/init.d').iterdir()
                     if re.fullmatch(r'S\d\d.*', p.name)}
            expected = {Path(p).name for p in profile if '/init.d/S' in p}
            if names == expected:
                return sorted(names)
    raise ValueError('Stock rootfs does not match the reviewed Mini-4 boot profile')


def tree(fs, inode=2, path='', seen=None):
    if seen is None:
        seen = set()
    if inode in seen:
        raise ValueError('Cyclic ext2 directory')
    seen.add(inode)
    result = {}
    for name, number in fs.directory(inode).items():
        if name in ('.', '..'):
            continue
        if '/' in name or '\x00' in name:
            raise ValueError('Invalid ext2 filename')
        node = fs.inode(number)
        mode, uid = struct.unpack_from('<HH', node)
        gid = struct.unpack_from('<H', node, 24)[0]
        child = path + '/' + name
        isdir = stat.S_ISDIR(mode)
        result[child] = (mode, uid, gid, None if isdir else __import__('hashlib').sha256(fs.contents(node)).hexdigest())
        if isdir:
            result.update(tree(fs, number, child, seen))
    return result


def tool(exe, args, log):
    p = subprocess.run([str(exe), *map(str, args)], capture_output=True, timeout=180,
                       env={**os.environ, 'LC_ALL': 'C', 'LANG': 'C'})
    Path(log).write_bytes(p.stdout + p.stderr)
    return p.returncode


def checked_binary(binary, public_key, roots):
    binary = Path(binary).resolve()
    manifest_path = binary.parent / 'build.json'
    m = json.loads(manifest_path.read_text(encoding='utf-8'))
    raw = read_public_key(public_key)
    from hashlib import sha256
    if (m.get('adbd_sha256') != sha(binary)
            or m.get('public_key_sha256') != sha256(raw).hexdigest()
            or m.get('patch_sha256') != sha(HERE / 'adbd.patch')
            or m.get('adbd_commit') != LOCK['adbd_commit']):
        raise ValueError('Binary or public key does not match this builder manifest')
    auth_file = binary.parent / 'auth-test.json'
    if not auth_file.is_file():
        raise ValueError('Run test-adbd on this build before preparing userdata')
    auth = json.loads(auth_file.read_text())
    if auth.get('adbd_sha256') != sha(binary) or auth.get('passed') is not True:
        raise ValueError('Authentication regression result is missing or stale')
    elf = inspect(binary)
    if elf['architecture'] != 'EM_AARCH64' or elf['interpreter'] != '/lib/ld-linux-aarch64.so.1':
        raise ValueError('Unsupported adbd ELF')
    checks = [audit(Path(root), binary) for root in roots]
    if not all(c['static_link_check_passed'] for c in checks):
        raise ValueError('adbd ABI does not match both supplied stock rootfs slots')
    return m, checks


def prepare_userdata(original, binary, public_key, roots, e2fs_dir, out):
    original = Path(original).resolve()
    if not original.is_file() or original.is_symlink():
        raise ValueError('Input must be a regular userdata backup file')
    if original.stat().st_size != 85229056:
        raise ValueError('Unsupported userdata size for this Mini-4 profile')
    header = original.read_bytes()[1024:2048]
    compat, incompat, rocompat = struct.unpack_from('<III', header, 92)
    if header[56:58] != b'\x53\xef' or compat & 4 or incompat & ~0x12 or rocompat & ~3:
        raise ValueError('Unsupported ext2 features (journal/extents/64bit are not supported)')
    names = sorted(set().union(*(stock_profile(root) for root in roots)))
    m, abi = checked_binary(binary, public_key, roots)
    before_hash = sha(original)
    before = tree(Ext2(original))
    blocked = [p for p in before if p.startswith('/capsula-local-v1')
               or p.startswith('/overlay/upper/etc/init.d/')]
    if blocked:
        raise ValueError('Existing custom payload or init overlay: use an untouched stock backup')
    out = Path(out).resolve()
    out.mkdir(parents=True, exist_ok=False)
    tools = Path(e2fs_dir).resolve()
    def exe(name):
        return tools / (name + ('.exe' if os.name == 'nt' else ''))
    # Keep an explicit recovery copy. Work exclusively on a second file.
    saved = out / 'userdata-original.img'
    shutil.copyfile(original, saved)
    image = out / 'userdata.partial.img'
    shutil.copyfile(original, image)
    if tool(exe('e2fsck'), ['-p', image], out / 'fsck-base.log') not in (0, 1):
        raise ValueError('Working copy needs manual filesystem repair; no candidate was finalized')
    if tree(Ext2(image)) != before:
        raise ValueError('Base repair changed original file data or metadata')
    payload = out / 'payload'
    files = {
        '/capsula-local-v1/bin/adbd': Path(binary).read_bytes(),
        '/capsula-local-v1/usb-only.sh': (HERE / 'usb-only.sh').read_bytes(),
        '/overlay/upper/etc/init.d/S99sysmon.sh':
            b'#!/bin/sh\n# Local Capsule USB-only dispatcher; vendor sysmon is not launched.\nexec /userdata/capsula-local-v1/usb-only.sh "${1:-start}"\n',
    }
    noop = b'#!/bin/sh\n# Disabled in the USB-only root image. Original remains in stock rootfs.\nexit 0\n'
    for name in names:
        if name[:3] > 'S22' and name != 'S99sysmon.sh':
            files['/overlay/upper/etc/init.d/' + name] = noop
    dirs = {'/capsula-local-v1', '/capsula-local-v1/bin', '/overlay',
            '/overlay/upper', '/overlay/upper/etc', '/overlay/upper/var',
            '/overlay/work', '/overlay/work/etc', '/overlay/work/var',
            '/overlay/upper/etc/init.d'}
    commands = []
    for path in sorted(dirs, key=lambda p: (p.count('/'), p)):
        if path not in before:
            commands.append('mkdir ' + path)
        elif not stat.S_ISDIR(before[path][0]):
            raise ValueError('Payload ancestor is not a directory')
    entries = []
    for path, data in files.items():
        local = payload / path.lstrip('/')
        local.parent.mkdir(parents=True, exist_ok=True)
        local.write_bytes(data)
        if '"' in local.as_posix() or '\n' in local.as_posix():
            raise ValueError('Unsupported quote or newline in output path')
        parent, name = path.rsplit('/', 1)
        commands += ['cd ' + parent, 'write "' + local.as_posix() + '" ' + name,
                     'set_inode_field ' + path + ' mode 0100755',
                     'set_inode_field ' + path + ' uid 0', 'set_inode_field ' + path + ' gid 0']
        entries.append(dict(path=path, sha256=sha(local), mode='0100755'))
    for path in sorted(dirs - before.keys()):
        commands += ['set_inode_field ' + path + ' mode 040700',
                     'set_inode_field ' + path + ' uid 0', 'set_inode_field ' + path + ' gid 0']
    batch = out / 'debugfs.commands'
    batch.write_text('\n'.join(commands) + '\n', encoding='utf-8', newline='\n')
    if tool(exe('debugfs'), ['-w', '-f', batch, image], out / 'debugfs.log'):
        raise ValueError('debugfs failed; no candidate was finalized')
    if tool(exe('e2fsck'), ['-fn', image], out / 'fsck-candidate.log') != 0:
        raise ValueError('Candidate filesystem failed read-only validation')
    after = tree(Ext2(image))
    if not all(after.get(p) == v for p, v in before.items()):
        raise ValueError('An original file, symlink or directory metadata was changed')
    if after.keys() - before.keys() != set(files) | (dirs - before.keys()):
        raise ValueError('Unexpected filesystem changes')
    for entry in entries:
        if after[entry['path']] != (0o100755, 0, 0, entry['sha256']):
            raise ValueError('Payload content or ownership validation failed')
    if sha(original) != before_hash or sha(saved) != before_hash:
        raise ValueError('Original recovery copy checksum mismatch')
    candidate_hash = sha(image)
    image.rename(out / 'userdata-root.img')
    result = dict(status='PC_VALIDATED_NOT_FLASHED', original_sha256=before_hash,
                  candidate_sha256=candidate_hash, bytes=original.stat().st_size,
                  preserved_entries=len(before), added_files=entries, adbd=m, abi=abi,
                  nand_written=False, device_runtime_tested=False,
                  recovery='Restore your userdata-original.img only to its original GPT range')
    (out / 'manifest.json').write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    return {'status': result['status'], 'preserved_entries': len(before),
            'candidate_sha256': candidate_hash, 'nand_written': False}
