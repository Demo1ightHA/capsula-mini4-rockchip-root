import hashlib
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch
import zlib

import capsule


def gpt_fixture():
    entries = bytearray(128 * 4)
    entries[:16] = b"x" * 16
    struct.pack_into("<QQ", entries, 32, 34, 39)
    entries[56:72] = "userdata".encode("utf-16-le")
    header = bytearray(512)
    header[:8] = b"EFI PART"
    struct.pack_into("<III", header, 8, 0x10000, 92, 0)
    struct.pack_into("<4Q", header, 24, 1, 100, 34, 90)
    struct.pack_into("<QIII", header, 72, 2, 4, 128, zlib.crc32(entries))
    struct.pack_into("<I", header, 16, zlib.crc32(header[:92]))
    return header + entries


class InspectorTests(unittest.TestCase):
    def test_header_first_and_whole_disk_gpt(self):
        with tempfile.TemporaryDirectory() as directory:
            image = Path(directory) / "gpt"
            for prefix in (b"", bytes(512)):
                image.write_bytes(prefix + gpt_fixture())
                info = capsule.inspect_gpt(image)
                self.assertEqual(info["partitions"][0]["bytes"], 3072)
                self.assertEqual(info["partitions"][0]["name"], "userdata")

    def test_corrupted_entries_fail(self):
        data = gpt_fixture()
        data[-1] ^= 1
        with tempfile.TemporaryDirectory() as directory:
            image = Path(directory) / "gpt"
            image.write_bytes(data)
            with self.assertRaisesRegex(ValueError, "entry CRC"):
                capsule.inspect_gpt(image)

    def test_corrupted_header_fail(self):
        data = gpt_fixture()
        data[24] ^= 1
        with tempfile.TemporaryDirectory() as directory:
            image = Path(directory) / "gpt"
            image.write_bytes(data)
            with self.assertRaisesRegex(ValueError, "header CRC"):
                capsule.inspect_gpt(image)

    def test_truncated_ext_image_fail(self):
        data = bytearray(2048)
        struct.pack_into("<I", data, 1028, 8)
        struct.pack_into("<H", data, 1080, 0xEF53)
        with tempfile.TemporaryDirectory() as directory:
            image = Path(directory) / "ext"
            image.write_bytes(data)
            with self.assertRaisesRegex(ValueError, "exceeds"):
                capsule.inspect_userdata(image)

    def test_loader_preserves_inputs_and_rejects_overwrite(self):
        original, boot = b"123456789", b"XY"
        expected = b"123XY6789"
        with tempfile.TemporaryDirectory() as directory:
            source, blob, output = (Path(directory) / n for n in ("source", "boot", "out"))
            source.write_bytes(original)
            blob.write_bytes(boot)
            with patch.multiple(
                capsule, EXE_SHA=hashlib.sha256(original).hexdigest(),
                BOOT_SHA=hashlib.sha256(boot).hexdigest(),
                PREPARED_SHA=hashlib.sha256(expected).hexdigest(),
                BOOT_OFFSET=3, BOOT_SIZE=2,
            ):
                capsule.prepare_loader(source, blob, output)
                self.assertEqual(output.read_bytes(), expected)
                self.assertEqual(source.read_bytes(), original)
                with self.assertRaises(FileExistsError):
                    capsule.prepare_loader(source, blob, output)


if __name__ == "__main__":
    unittest.main()
