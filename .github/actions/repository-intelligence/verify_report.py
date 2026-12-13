"""Verify report integrity and expected snapshot. Checksums are not signatures."""
import argparse
import hashlib
import json
import re
from pathlib import Path, PurePosixPath

REQUIRED={'manifest.json','inventory.json','symbols.json','edges.json','slices.json','dependencies.json','python-graph.json','en/README.md','nl/README.md'}
HEX=re.compile(r'^[a-f0-9]{64}$')

def verify(root, expected_commit=None):
    root=Path(root)
    if root.is_symlink() or not root.is_dir():
        raise ValueError('Report must be a regular directory')
    checksum=root/'checksums.json'
    if checksum.is_symlink() or not checksum.is_file() or checksum.stat().st_size>16_000_000:
        raise ValueError('Invalid checksum index')
    index=json.loads(checksum.read_text(encoding='utf-8'))
    if index.get('algorithm')!='sha256' or not isinstance(index.get('files'),dict):
        raise ValueError('Unsupported checksum contract')
    entries=index['files']
    if not REQUIRED.issubset(entries):
        raise ValueError('Required report files missing')
    actual=set()
    for path in root.rglob('*'):
        if path.is_symlink():
            raise ValueError('Symlink in report')
        if path.is_file() and path!=checksum:
            actual.add(path.relative_to(root).as_posix())
    if actual!=set(entries):
        raise ValueError('Report file set mismatch')
    for rel,digest in entries.items():
        p=PurePosixPath(rel)
        if p.is_absolute() or '..' in p.parts or '\\' in rel or not isinstance(digest,str) or not HEX.fullmatch(digest):
            raise ValueError('Invalid checksum entry')
        with (root/rel).open('rb') as stream:
            observed=hashlib.file_digest(stream,'sha256').hexdigest()
        if observed!=digest:
            raise ValueError('Checksum mismatch')
    manifest=json.loads((root/'manifest.json').read_text(encoding='utf-8'))
    if manifest.get('schema_version')!=2 or not re.fullmatch(r'[0-9a-f]{40,64}',manifest.get('commit','')):
        raise ValueError('Invalid manifest version or commit')
    if expected_commit and manifest['commit']!=expected_commit:
        raise ValueError('Snapshot does not match expected commit')
    if manifest.get('runtime_verified') is not False or manifest.get('semantic_completeness_verified') is not False:
        raise ValueError('Unsupported verification claim')
    rows=json.loads((root/'inventory.json').read_text(encoding='utf-8'))
    if not isinstance(rows,list) or len(rows)!=manifest.get('tracked_files'):
        raise ValueError('Inventory count mismatch')
    counts={}
    for row in rows:
        status=row['status']; counts[status]=counts.get(status,0)+1
    if counts!=manifest.get('statuses'):
        raise ValueError('Coverage count mismatch')
    if manifest.get('synthesis_generated') and not {'en/architecture.md','nl/architecture.md'}.issubset(entries):
        raise ValueError('Missing bilingual synthesis')
    for rel in entries:
        if rel.startswith('en/slices/') and 'nl/'+rel[3:] not in entries or rel.startswith('nl/slices/') and 'en/'+rel[3:] not in entries:
            raise ValueError('Missing bilingual slice')
    return manifest

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('report')
    parser.add_argument('--commit')
    args=parser.parse_args()
    try:
        verify(args.report,args.commit)
    except (OSError,ValueError,TypeError,KeyError,AttributeError) as exc:
        # Never echo untrusted report strings or paths to CI logs.
        print('Report integrity verification failed: '+type(exc).__name__)
        return 2
    print('Report integrity and manifest consistency verified; semantic correctness not verified.')
    return 0

if __name__=='__main__':
    raise SystemExit(main())
