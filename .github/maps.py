"""Validate a Drive ZIP and publish metadata only. No map files enter Git."""
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile
from urllib.parse import parse_qs, urlsplit
import zipfile

MAPS = ("earth.nm7", "VNM.nm7")
EXPECTED = {*MAPS, "VNM.nsc"}
# Observed in both working SpeedGuard maps, alongside Index.082.nti.
# This is a conservative allowlist, not a guarantee of native engine support.
PROFILE = (82, 160)
OUT = Path("maps/maps.json")


def require(ok, why):
    if not ok:
        raise ValueError(why)


def checksum(stream):
    h = hashlib.sha256()
    for chunk in iter(lambda: stream.read(1024 * 1024), b''):
        h.update(chunk)
    return h.hexdigest()


def check_headers(z):
    errors = []
    for name in MAPS:
        with z.open(name) as stream:
            header = stream.read(64)
        if len(header) != 64 or header[:4] != b'GNM3' or header[24:28] != b'NIDX':
            errors.append(f'{name}: thiếu header GNM3/NIDX hợp lệ')
            continue
        nidx = struct.unpack_from('<H', header, 0x1c)[0]
        stride = struct.unpack_from('<I', header, 0x3c)[0]
        print(f'{name}: NIDX={nidx}, entry_size={stride}')
        if (nidx, stride) != PROFILE:
            errors.append(f'{name}: NIDX={nidx}, entry_size={stride}, '
                          f'cần NIDX={PROFILE[0]}, entry_size={PROFILE[1]}')
    if errors:
        raise ValueError('Không phát hành bản đồ. ' + ' | '.join(errors))


def inspect_archive(archive):
    with zipfile.ZipFile(archive) as z:
        require(len(z.infolist()) == 3 and set(z.namelist()) == EXPECTED,
                'Expected exactly earth.nm7, VNM.nm7 and VNM.nsc at ZIP root')
        require(sum(i.file_size for i in z.infolist()) < 1500 * 1024**2, 'Too large')
        for info in z.infolist():
            require(info.file_size > 1024 and info.compress_type in (0, 8)
                    and not info.flag_bits & 1, 'Unsupported ZIP')
        check_headers(z)
        files = {}
        for info in z.infolist():
            with z.open(info) as f:
                files[info.filename] = dict(size=info.file_size, sha256=checksum(f))
        return files


def publish():
    link = Path('maps_link.md').read_text().strip()
    parts = urlsplit(link)
    require(parts.scheme == 'https' and parts.netloc in ('drive.google.com', 'drive.usercontent.google.com'),
            'Use a public Google Drive link')
    fid = parse_qs(parts.query).get('id', [''])[0] or parts.path.split('/d/')[-1].split('/')[0]
    require(re.fullmatch('[a-zA-Z0-9_-]{12,128}', fid), 'Invalid Drive ID')
    url = 'https://drive.usercontent.google.com/download?id=' + fid + '&export=download&authuser=0'
    with tempfile.TemporaryDirectory() as d:
        archive = Path(d) / 'bundle'

        def fetch(u):
            subprocess.run(['curl', '-fsS', '--max-filesize', '1073741824', '--max-time',
                            '600', '--retry', '2', '-o', archive, u], check=True)

        fetch(url)
        title = ''
        if archive.stat().st_size < 65536:
            title = archive.read_text()
            token = re.search(r'name="uuid" value="([a-f0-9-]{36})"', title)
            require(token, 'Drive permission or quota error')
            fetch(url + '&confirm=t&uuid=' + token[1])
        files = inspect_archive(archive)
        with archive.open('rb') as f:
            sha = checksum(f)
        match = re.search(r'20[0-9]{2}Q[1-4]', title)
        label = match[0] if match else sha[:8]
        if OUT.exists():
            old = json.loads(OUT.read_text())
            if re.fullmatch('20[0-9]{2}Q[1-4]', old['version']) and match:
                require(label >= old['version'], 'Refusing older map quarter')
        OUT.parent.mkdir(exist_ok=True)
        metadata = dict(version=label, id=fid, size=archive.stat().st_size, sha256=sha, files=files,
                        compatibility=dict(nidx=PROFILE[0], entry_size=PROFILE[1]))
        OUT.write_text(json.dumps(metadata, indent=2, sort_keys=True) + '\n')
        print(label, sha)


if __name__ == '__main__':
    try:
        publish()
    except ValueError as exc:
        print(f'::error::{exc}')
        if os.getenv('GITHUB_STEP_SUMMARY'):
            with open(os.environ['GITHUB_STEP_SUMMARY'], 'a') as summary:
                print(f'### SpeedGuard · Từ chối gói bản đồ\n\n{exc}\n\nKhông thay đổi bản phát hành.', file=summary)
        raise SystemExit(1)
