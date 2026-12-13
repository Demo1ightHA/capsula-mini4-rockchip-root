import base64
import json
from pathlib import Path
import struct
import tempfile
import unittest

from builder.build import LOCK, prepare_sources, read_public_key
from builder.ext2 import Ext2
from builder.image import prepare_userdata, stock_profile


def public_blob():
    # A disposable structural fixture, not an authentication identity.
    n = 2**2047 + 12345
    return (struct.pack('<II', 64, (-pow(n, -1, 2**32)) % 2**32)
            + n.to_bytes(256, 'little') + pow(2, 4096, n).to_bytes(256, 'little')
            + struct.pack('<I', 65537))


class BuilderSafety(unittest.TestCase):
    def test_public_key_validation_and_comment_discard(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'key.pub'
            p.write_bytes(base64.b64encode(public_blob()) + b' private-comment-not-embedded')
            self.assertEqual(read_public_key(p), public_blob())
            raw = bytearray(public_blob())
            raw[264] ^= 1
            p.write_bytes(base64.b64encode(raw))
            with self.assertRaises(ValueError):
                read_public_key(p)

    def test_private_or_empty_key_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'key'
            for content in (b'', b'-----BEGIN PRIVATE KEY-----', b'not-base64'):
                p.write_bytes(content)
                with self.assertRaises(ValueError):
                    read_public_key(p)

    def test_source_archive_mismatch_stops_before_extraction(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            archive = p / 'source.tar.gz'
            archive.write_bytes(b'wrong input')
            with self.assertRaises(ValueError):
                prepare_sources(p / 'source', archive=archive)
            self.assertFalse((p / 'source').exists())
            self.assertEqual(archive.read_bytes(), b'wrong input')

    def test_unsupported_image_leaves_input_and_output_untouched(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            image = p / 'userdata.img'
            image.write_bytes(b'not a supported userdata backup')
            with self.assertRaises(ValueError):
                prepare_userdata(image, p / 'adbd', p / 'key.pub', [], p, p / 'out')
            self.assertEqual(image.read_bytes(), b'not a supported userdata backup')
            self.assertFalse((p / 'out').exists())

    def test_unknown_stock_profile_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                stock_profile(Path(tmp))

    def test_ext2_bad_superblock_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'bad.img'
            p.write_bytes(bytes(2048))
            with self.assertRaises(ValueError):
                Ext2(p)

    def test_lock_does_not_depend_on_owner_image_or_identity(self):
        self.assertEqual(LOCK['adbd_commit'], 'a1b91d7eb8eac41a799308ea1194cf042d0d34c6')
        self.assertEqual(len(LOCK['stock_profiles']), 2)
        self.assertNotIn('public_key', json.dumps(LOCK))


if __name__ == '__main__':
    unittest.main()
