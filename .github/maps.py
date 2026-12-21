"""Build metadata only. Never upload or extract map content to the repository."""
import hashlib, json, pathlib, re, subprocess, tempfile, zipfile
from urllib.parse import urlencode, parse_qs, urlsplit

def require(ok, why):
    if not ok:
        raise ValueError(why)

link = pathlib.Path('maps_link.md').read_text().strip()
parts = urlsplit(link)
require(parts.scheme == 'https' and parts.netloc in ('drive.google.com','drive.usercontent.google.com'), 'Use a public Google Drive link')
fid = parse_qs(parts.query).get('id', [''])[0] or parts.path.split('/d/')[-1].split('/')[0]
require(re.fullmatch('[a-zA-Z0-9_-]{12,128}',fid), 'Invalid Drive ID')
url = 'https://drive.usercontent.google.com/download?id='+fid+'&export=download&authuser=0'
expected = {'earth.nm7','VNM.nm7','VNM.nsc'}
out = pathlib.Path('maps/maps.json')

def checksum(stream):
    h=hashlib.sha256()
    for chunk in iter(lambda:stream.read(1024*1024), b''):
        h.update(chunk)
    return h.hexdigest()

with tempfile.TemporaryDirectory() as d:
    archive=pathlib.Path(d)/'bundle'
    def fetch(u):
        subprocess.run(['curl','-fsS','--max-filesize','1073741824','--max-time','600','--retry','2','-o',archive,u],check=True)
    fetch(url)
    title=''
    if archive.stat().st_size < 65536:
        html=archive.read_text()
        token=re.search(r'name="uuid" value="([a-f0-9-]{36})"',html)
        require(token, 'Drive permission or quota error')
        title=html
        fetch(url+'&confirm=t&uuid='+token[1])
    with zipfile.ZipFile(archive) as z:
        require(len(z.infolist())==3 and set(z.namelist())==expected,'Expected exactly three map files')
        require(sum(i.file_size for i in z.infolist()) < 1500*1024**2,'Too large')
        files={}
        for info in z.infolist():
            require(info.file_size>1024 and info.compress_type in (0,8),'Unsupported ZIP')
            with z.open(info) as f:
                files[info.filename]=dict(size=info.file_size,sha256=checksum(f))
    with archive.open('rb') as f:
        sha=checksum(f)
    match=re.search(r'20[0-9]{2}Q[1-4]',title)
    label=match[0] if match else sha[:8]
    if out.exists():
        old=json.loads(out.read_text())
        if re.fullmatch('20[0-9]{2}Q[1-4]',old['version']) and match:
            require(label>=old['version'],'Refusing older map quarter')
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps(dict(version=label,id=fid,size=archive.stat().st_size,sha256=sha,files=files),indent=2,sort_keys=True)+'\n')
    print(label,sha)
