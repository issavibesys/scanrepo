"""Read-only Git snapshot analysis; standard-library only."""
import ast
import fnmatch
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
# Import the package shipped with this action, never a package in the scanned checkout.
ACTION_DIR = Path(__file__).resolve().parent
if __name__ == "__main__":
    sys.path[:0] = [str(ACTION_DIR), str(ACTION_DIR.parents[2])]
from graph import python_graph, declared_dependencies
from cargo_graph import cargo_graph
from scanrepo.git_snapshot import GitSnapshot, GitSnapshotDeadline, GitSnapshotError

PROMPT = Path(__file__).with_name('PROMPT.md').read_text(encoding='utf-8')
DENY = ('*.pem','*.key','*.p12','*.pfx','*.jks','*.keystore','*.sqlite*','*.db','*.lock','*lock.json','*lock.yaml','*.min.js','*.map','*.zip','*.tar*','*.png','*.jpg','*.pdf','*.woff*','*.exe','*.dll','*.so','*.der','*.crt','*.cer','*credentials*','*secrets*','*secret*','*.env*','*.npmrc','*.pypirc','*.netrc','*.gitmodules','*id_rsa*','*id_ed25519*')
DENY_DIR = {'.git','node_modules','vendor','dist','build','.next','coverage','__pycache__','.venv','venv','.terraform','secrets','credentials'}
SENSITIVE = re.compile(r'-----BEGIN [^-]*PRIVATE KEY-----|\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,}|AKIA[A-Z0-9]{16})\b|(?:api[_-]?key|password|secret|token)\s*[:=]\s*[\"\'][^\"\'\n]{12,}[\"\']', re.I)
DECL = re.compile(r'^\s*(?:(?:export|public|private|protected|static|async|abstract|final|internal|pub|default)\s+)*(?:(?:function|class|interface|struct|enum|trait|fn|func|def)\s+([\w$]+)|(?:const|let|var)\s+([\w$]+)\s*=\s*(?:async\s*)?\([^)]*\)\s*=>)')
IMPORT = re.compile(r'^\s*(?:import\b|from\s+\S+\s+import\b|use\b|using\b|#include\b|require\s*\()')


def excluded(path, patterns):
    p = Path(path.lower())
    return bool(set(p.parts) & DENY_DIR) or any(fnmatch.fnmatch(path.lower(), g.lower()) or fnmatch.fnmatch(p.name, g.lower()) for g in (*DENY, *patterns))


FILE_BYTE_LIMIT = 500_000


def inventory(snapshot, patterns):
    for entry in snapshot.entries():
        path = os.fsdecode(entry.path)
        row = dict(path=path, blob=entry.oid, size=entry.size, status='eligible')
        if not entry.regular:
            row['status']='non_regular_or_submodule'
        elif excluded(path, patterns):
            row['status']='excluded_by_policy'
        elif entry.size is None:
            row['status']='binary_or_unreadable'
        elif entry.size > FILE_BYTE_LIMIT:
            row['status']='oversize'
        yield row, entry


def symbols_for(path, source):
    if path.endswith('.py'):
        try:
            tree = ast.parse(source)
            result = []
            def visit(node, scope=''):
                for child in ast.iter_child_nodes(node):
                    if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                        name = scope + child.name
                        result.append(dict(name=name, line=child.lineno, end=getattr(child,'end_lineno',child.lineno), kind=type(child).__name__, certainty='parsed'))
                        visit(child, name+'.')
                    else:
                        visit(child, scope)
            visit(tree)
            return result, 'python_ast'
        except (SyntaxError, ValueError, RecursionError):
            pass
    return [dict(name=m.group(1) or m.group(2), line=i, kind='declaration_candidate', certainty='heuristic') for i,line in enumerate(source.splitlines(),1) if (m:=DECL.match(line))], 'heuristic_incomplete'


def static_edges(path, source):
    if not path.endswith('.py'):
        return []
    try:
        tree=ast.parse(source)
    except (SyntaxError, ValueError, RecursionError):
        return []
    edges=[]
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            targets=[x.name for x in node.names]
            kind='import'
        elif isinstance(node, ast.ImportFrom):
            targets=['.'*node.level+(node.module or '')+':'+x.name for x in node.names]
            kind='import_from'
        elif isinstance(node, ast.Call) and isinstance(node.func,(ast.Name,ast.Attribute)):
            parts=[]; ref=node.func
            while isinstance(ref,ast.Attribute):
                parts.append(ref.attr); ref=ref.value
            if not isinstance(ref,ast.Name):
                continue
            targets=['.'.join([ref.id,*reversed(parts)])]
            kind='call_candidate'
        else:
            continue
        for target in targets:
            if len(target)<=300 and not SENSITIVE.search(target):
                edges.append(dict(path=path,source=path,target=target,kind=kind,line=node.lineno,certainty='observed' if kind.startswith('import') else 'inferred',producer='python_ast'))
    return edges


def slices(source, max_lines=100, max_chars=12000):
    # Never silently truncate a long line; split its text into numbered fragments.
    batch, size, start = [], 0, 1
    for n,line in enumerate(source.splitlines(),1):
        fragments = [line[i:i+max_chars//2] for i in range(0,len(line),max_chars//2)] or ['']
        for part, fragment in enumerate(fragments,1):
            entry = f'{n}.{part}: {fragment}' if len(fragments)>1 else f'{n}: {fragment}'
            if batch and (len(batch)>=max_lines or size+len(entry)>max_chars):
                yield start, end, '\n'.join(batch)
                batch, size = [], 0
            if not batch:
                start=n
            batch.append(entry); size+=len(entry)+1; end=n
    if batch:
        yield start, end, '\n'.join(batch)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, 'Redirect refused', headers, fp)


class AI:
    def __init__(self, mode, model, limit):
        self.calls=0; self.limit=limit; self.model=model; self.mode=mode; self.blocked=False
        if mode not in ('static','ai') or not 1<=limit<=10000:
            raise ValueError('Invalid mode or request cap')
        if mode=='ai':
            self.url=os.environ.get('AUDIT_API_URL','').rstrip('/')
            self.key=os.environ.get('AUDIT_API_KEY','')
            url=urllib.parse.urlsplit(self.url)
            if url.scheme!='https' or not url.hostname or url.username or url.password or url.query or url.fragment or not self.key or not model:
                raise ValueError('AI requires HTTPS AUDIT_API_URL, AUDIT_API_KEY and model')
    def request(self, data, synthesis=False):
        if self.mode!='ai' or self.calls>=self.limit or self.blocked:
            raise RuntimeError('AI disabled or request cap reached')
        self.calls+=1
        payload=dict(model=self.model, messages=[dict(role='system',content=PROMPT),dict(role='user',content=json.dumps(data,ensure_ascii=True))], max_tokens=6000)
        req=urllib.request.Request(self.url+'/chat/completions', data=json.dumps(payload).encode(),headers={'Authorization':'Bearer '+self.key,'Content-Type':'application/json'})
        try:
            with urllib.request.build_opener(NoRedirect()).open(req, timeout=120) as response:
                raw=json.loads(response.read(4_000_000))
        except urllib.error.HTTPError as exc:
            if exc.code in (400,401,403,404,429):
                self.blocked=True
            raise
        choice=raw['choices'][0]
        if choice.get('finish_reason') not in ('stop',None):
            raise ValueError('Incomplete provider response')
        obj=json.loads(choice['message']['content'])
        validate(obj,data,synthesis)
        return obj


def validate(obj,data,synthesis=False):
    if not isinstance(obj,dict) or not all(isinstance(obj.get(k),str) and obj[k].strip() for k in ('en','nl')):
        raise ValueError('Bilingual contract violated')
    if SENSITIVE.search(json.dumps(obj)):
        raise ValueError('Potential secret in model output')
    if synthesis:
        return
    for key in ('symbols','edges','unresolved'):
        if not isinstance(obj.get(key),list):
            raise ValueError('Missing structured evidence')
    for key, fields in [('symbols',('name','kind')),('edges',('source','target','kind','certainty'))]:
        for item in obj[key]:
            if not isinstance(item,dict) or not all(isinstance(item.get(k),str) and item[k] for k in fields) or type(item.get('line')) is not int or not data['start']<=item['line']<=data['end']:
                raise ValueError('Invalid record or line reference')
            if key=='edges' and item['certainty'] not in ('observed','inferred','unknown'):
                raise ValueError('Invalid edge certainty')
    if not all(isinstance(x,str) for x in obj['unresolved']):
        raise ValueError('Invalid unresolved record')


def write_json(path,obj):
    path.write_text(json.dumps(obj,ensure_ascii=True,indent=2)+'\n',encoding='utf-8')


def md(value):
    # Metadata is untrusted: use JSON escaping and remove HTML/Markdown delimiters.
    return json.dumps(value,ensure_ascii=True).replace('&','&amp;').replace('<','&lt;').replace('>','&gt;').replace('|','&#124;').replace('`','&#96;')


def main():
    mode=os.getenv('AUDIT_MODE','static')
    ai=AI(mode,os.getenv('AUDIT_MODEL',''),int(os.getenv('AUDIT_MAX_CALLS','40')))
    patterns=[p.strip() for p in os.getenv('AUDIT_EXCLUDE','').split(',') if p.strip()]
    name=os.getenv('AUDIT_OUTPUT','repository-intelligence')
    if not re.fullmatch(r'[A-Za-z0-9_-]+',name):
        raise ValueError('Invalid output directory name')
    out=Path(os.environ['RUNNER_TEMP'])/name
    out.mkdir(mode=0o700,exist_ok=False)
    if os.getenv('GITHUB_OUTPUT'):
        with open(os.environ['GITHUB_OUTPUT'],'a',encoding='utf-8') as f: f.write(f'report_path={out}\n')
    selected=os.environ.get('AUDIT_SNAPSHOT_COMMIT','')
    deadline=time.monotonic()+300 if mode=='static' else None
    snapshot=(GitSnapshot.from_checkout_root(Path.cwd(),selected,deadline=deadline) if selected
              else GitSnapshot.at_head(Path.cwd(),deadline=deadline))
    commit=snapshot.commit
    rows=[]; all_symbols=[]; all_edges=[]; results=[]; synthesis_groups=[]
    graph_sources={}; graph_bytes=0; graph_skipped=[]; dependencies=[]
    cargo_sources={}; cargo_bytes=0; cargo_skipped=[]; cargo_budget=4_000_000
    # Hard resource budgets: every unprocessed tracked entry remains in inventory.
    scanned_bytes=0; static_budget=64_000_000; graph_budget=16_000_000
    for row,entry in inventory(snapshot,patterns):
        rows.append(row)
        if row['status']!='eligible': continue
        if scanned_bytes+row['size']>static_budget:
            row['status']='static_budget_exhausted'; continue
        scanned_bytes+=row['size']
        try:
            raw=snapshot.read_blob(entry,max_bytes=FILE_BYTE_LIMIT)
            source=raw.decode('utf-8')
            if '\x00' in source: raise UnicodeError()
        except GitSnapshotDeadline:
            raise
        except (UnicodeError,GitSnapshotError):
            row['status']='binary_or_unreadable'; continue
        if SENSITIVE.search(source):
            row['status']='potential_secret_excluded'; continue
        row['blob_sha256']=hashlib.sha256(raw).hexdigest()
        dependencies.extend(declared_dependencies(row['path'],source))
        if Path(row['path']).name == 'Cargo.toml':
            if cargo_bytes+len(raw)<=cargo_budget:
                cargo_sources[row['path']]=source; cargo_bytes+=len(raw)
            else:
                cargo_skipped.append(row['path'])
        if row['path'].endswith('.py'):
            if graph_bytes+len(raw)<=graph_budget:
                graph_sources[row['path']]=source; graph_bytes+=len(raw)
            else:
                graph_skipped.append(row['path'])
        syms, parser=symbols_for(row['path'],source)
        row.update(parser=parser, lines=len(source.splitlines()), symbols=len(syms), imports=[i for i,line in enumerate(source.splitlines(),1) if IMPORT.match(line)])
        all_symbols.extend(dict(path=row['path'],**s) for s in syms)
        all_edges.extend(static_edges(row['path'],source))
        row['status']='static_only'
        if mode=='static': continue
        chunks=list(slices(source)); row.update(slices=len(chunks), analyzed=0, failed=0)
        row['unresolved_count']=0
        documented=set()
        for index,(start,end,content) in enumerate(chunks):
            # Reserve one request for synthesis when possible.
            if ai.blocked or ai.calls>=max(1,ai.limit-1): break
            data=dict(mode='slice',commit=commit,path=row['path'],start=start,end=end,source=content)
            try:
                obj=ai.request(data)
            except Exception as exc:
                row['failed']+=1
                results.append(dict(path=row['path'],start=start,end=end,error=type(exc).__name__))
                continue
            ident=hashlib.sha256((row['path']+'\0'+str(index)).encode(errors='surrogateescape')).hexdigest()[:24]
            results.append(dict(path=row['path'],start=start,end=end,id=ident,unresolved=obj['unresolved'],symbols=obj['symbols']))
            all_edges.extend(dict(e, path=row['path'], producer='ai_unverified', claimed_certainty=e['certainty'], certainty='unknown') for e in obj['edges'])
            documented.update((x['name'],x['line']) for x in obj['symbols'])
            row['analyzed']+=1; row['unresolved_count']+=len(obj['unresolved'])
            for lang in ('en','nl'):
                folder=out/lang/'slices'; folder.mkdir(parents=True,exist_ok=True)
                (folder/(ident+'.md')).write_text(f'# {md(row["path"])} — L{start}–{end}\n\n'+obj[lang]+'\n',encoding='utf-8')
            synthesis_groups.append(dict(path=row['path'],start=start,end=end,summary=obj['en'],edges=obj['edges'],unresolved=obj['unresolved']))
        row['unmatched_symbols']=[s for s in syms if (s['name'],s['line']) not in documented]
        row['status']='ai_slices_processed' if row['analyzed']==len(chunks) and chunks else ('empty_file' if not chunks else 'ai_partial')
    # A single bounded synthesis; never silently present a truncated subset as full coverage.
    included=[]; used=0; synthesis=None
    for item in synthesis_groups:
        size=len(json.dumps(item,ensure_ascii=True))
        if used+size>65000: break
        included.append(item); used+=size
    if included and ai.calls<ai.limit and not ai.blocked:
        try:
            synthesis=ai.request(dict(mode='synthesis',commit=commit,total_files=len(rows),total_successful_slices=len(synthesis_groups),included_slices=len(included),evidence=included),True)
        except Exception as exc:
            results.append(dict(stage='synthesis',error=type(exc).__name__))
    graph=python_graph(graph_sources)
    graph['skipped_by_graph_budget']=graph_skipped
    graph['scope']='processed Python sources only; consult inventory for excluded files'
    all_edges.extend(graph['edges'])
    cargo=cargo_graph(cargo_sources)
    cargo.update(commit=commit, skipped_by_graph_budget=cargo_skipped)
    status_counts={s:sum(r['status']==s for r in rows) for s in sorted({r['status'] for r in rows})}
    # Processing completeness does not imply semantic or runtime completeness.
    complete=bool(rows) and mode=='ai' and all(r['status'] in ('ai_slices_processed','empty_file') for r in rows) and synthesis is not None and len(included)==len(synthesis_groups) and not any(r.get('unresolved_count',0) or r.get('unmatched_symbols') for r in rows)
    manifest=dict(schema_version=2,commit=commit,mode=mode,static_bytes=scanned_bytes,static_byte_limit=static_budget,graph_bytes=graph_bytes,graph_byte_limit=graph_budget,graph_skipped=len(graph_skipped),provider_blocked=ai.blocked,tracked_files=len(rows),statuses=status_counts,ai_calls=ai.calls,ai_call_limit=ai.limit,synthesis_included=len(included),synthesis_available=len(synthesis_groups),synthesis_generated=bool(synthesis),unmatched_detected_symbols=sum(len(r.get('unmatched_symbols',[])) for r in rows),processing_gate_passed=complete,runtime_verified=False,semantic_completeness_verified=False)
    manifest.update(cargo_manifests=cargo['manifest_count'], cargo_candidate_edges=len(cargo['edges']),
                    cargo_unresolved=len(cargo['unresolved']), cargo_graph_skipped=len(cargo_skipped))
    write_json(out/'cargo-graph.json',cargo)
    write_json(out/'manifest.json',manifest); write_json(out/'inventory.json',rows); write_json(out/'symbols.json',all_symbols); write_json(out/'edges.json',all_edges); write_json(out/'slices.json',results); write_json(out/'python-graph.json',graph); write_json(out/'dependencies.json',dict(schema_version=1,scope='declared names only; not a resolved SBOM',dependencies=dependencies))
    for lang in ('en','nl'):
        folder=out/lang; folder.mkdir(exist_ok=True)
        title='Repository intelligence' if lang=='en' else 'Repository-inzicht'
        notice=('Static/AI evidence only. No tests or target code executed. Symbol heuristics and AI claims are not independently validated. Unprocessed and excluded files are explicit; absence of evidence is not evidence of absence.' if lang=='en' else 'Alleen statische/AI-evidence. Geen tests of doelcode uitgevoerd. Symboolheuristieken en AI-beweringen zijn niet onafhankelijk gevalideerd. Niet-verwerkte en uitgesloten bestanden zijn expliciet; ontbrekend bewijs bewijst geen afwezigheid.')
        table='\n'.join(f'| {md(r["path"])} | {r["status"]} | {r.get("symbols","—")} | {r.get("analyzed","—")}/{r.get("slices","—")} |' for r in rows)
        header='File | Status | Symbols | AI slices' if lang=='en' else 'Bestand | Status | Symbolen | AI-segmenten'
        overview=f'# {title}\n\n{notice}\n\n```json\n{json.dumps(manifest,indent=2)}\n```\n\n| {header} |\n|---|---|---:|---:|\n{table}\n'
        links='\n'.join(f'- [{md(r["path"])} L{r["start"]}–{r["end"]}](slices/{r["id"]}.md)' for r in results if 'id' in r)
        overview+='\n## Slice index / Segmentindex\n\n'+links+'\n'
        (folder/'README.md').write_text(overview,encoding='utf-8')
        if synthesis:
            (folder/'architecture.md').write_text(f'# Synthesis / Synthese ({len(included)}/{len(synthesis_groups)} slices)\n\n'+notice+'\n\n'+synthesis[lang]+'\n',encoding='utf-8')
    checksums={str(p.relative_to(out)):hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(out.rglob('*')) if p.is_file()}
    write_json(out/'checksums.json',dict(algorithm='sha256',files=checksums))
    print(f'Repository intelligence: {len(rows)} entries; {ai.calls} AI calls; processing gate={complete}')
    if os.getenv('AUDIT_REQUIRE_COMPLETE','false').lower()=='true' and not complete:
        return 2
    return 0


if __name__=='__main__':
    raise SystemExit(main())
