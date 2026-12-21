import io
from pathlib import Path
import runpy
import struct
import unittest
import zipfile

inspect = runpy.run_path(str(Path(__file__).with_name('maps.py')))['inspect_archive']


def header(nidx=82, stride=160):
    b = bytearray(2048)
    b[:4] = b'GNM3'
    b[24:28] = b'NIDX'
    struct.pack_into('<H', b, 28, nidx)
    struct.pack_into('<I', b, 60, stride)
    return bytes(b)


def inspect_pair(earth, vietnam):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, 'w') as z:
        z.writestr('earth.nm7', earth)
        z.writestr('VNM.nm7', vietnam)
        z.writestr('VNM.nsc', bytes(2048))
    return inspect(stream)


class ProfileTest(unittest.TestCase):
    def test_known_profile(self):
        self.assertEqual(len(inspect_pair(header(), header())), 3)

    def test_failed_release(self):
        with self.assertRaisesRegex(ValueError, 'earth.nm7.*VNM.nm7'):
            inspect_pair(header(78, 156), header(78, 156))

    def test_mixed_or_malformed(self):
        for bad in (header(78), header(82, 156), header(83), bytes(2048),
                    header().replace(b'NIDX', b'XXXX'), header().replace(b'GNM3', b'XXXX')):
            for pair in ((bad, header()), (header(), bad)):
                with self.subTest(), self.assertRaises(ValueError):
                    inspect_pair(*pair)


if __name__ == '__main__':
    unittest.main()
