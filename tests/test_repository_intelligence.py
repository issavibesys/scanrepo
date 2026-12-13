import importlib.util
import json
import os
import subprocess
import sys
import urllib.error
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('audit',ROOT/'.github/actions/repository-intelligence/audit.py')
sys.path.insert(0,str(ROOT/'.github/actions/repository-intelligence'))
audit=importlib.util.module_from_spec(spec); spec.loader.exec_module(audit)
import verify_report
sys.path.pop()

class RepositoryIntelligenceTests(unittest.TestCase):
    def test_ast_nested(self):
        syms, parser=audit.symbols_for('x.py','class A:\n    async def x(self):\n        def y(): pass\n')
        self.assertEqual(parser,'python_ast'); self.assertEqual([x['name'] for x in syms],['A','A.x','A.x.y'])
    def test_chunk_long_lines(self):
        chunks=list(audit.slices('x'*40000+'\nlast',max_chars=1000))
        self.assertTrue(all(len(c[2])<=1000 for c in chunks)); self.assertEqual(sum(c[2].count('x') for c in chunks),40000); self.assertEqual(chunks[-1][1],2)
    def test_exclusion(self):
        for path in ('.env.local','foo/key.pem','node_modules/a.js','vendor/x','a/credentials.json','package-lock.json'):
            self.assertTrue(audit.excluded(path,[]),path)
        self.assertFalse(audit.excluded('src/app.py',[]))
    def test_validate(self):
        good=dict(en='EN',nl='NL',symbols=[dict(name='f',kind='function',line=1)],edges=[],unresolved=[])
        audit.validate(good,dict(start=1,end=2))
        good['symbols'][0]['line']=3
        with self.assertRaises(ValueError): audit.validate(good,dict(start=1,end=2))
    def test_ai_config(self):
        with patch.dict(os.environ,{'AUDIT_API_URL':'http://example.invalid','AUDIT_API_KEY':'x'}):
            with self.assertRaises(ValueError): audit.AI('ai','model',5)
    def test_python_graph(self):
        sources={
            'src/pkg/__init__.py':'',
            'src/pkg/db.py':'def save(x): return x\n',
            'src/pkg/service.py':'from .db import save as persist\ndef run(): return persist(1)\n',
            'src/pkg/other.py':'from .db import save\ndef run(save): return save(1)\n',
        }
        graph=audit.python_graph(sources)
        calls=[e for e in graph['edges'] if e['kind']=='call_candidate']
        self.assertEqual(len(calls),1)
        self.assertEqual(calls[0]['source'],'src/pkg/service.py::run')
        self.assertEqual(calls[0]['target'],'src/pkg/db.py')
        self.assertEqual(calls[0]['target_line'],1)
        self.assertEqual(calls[0]['certainty'],'inferred')
    def test_graph_ambiguous_modules(self):
        graph=audit.python_graph({'src/a.py':'def x(): pass','a.py':'def x(): pass','b.py':'from a import x\nx()'})
        self.assertFalse(graph['edges'])
        self.assertTrue(graph['unresolved'])
    def test_declared_dependencies(self):
        deps=audit.declared_dependencies('package.json','{"dependencies":{"react":"^19","@a/b":"https://user:password@example.invalid"},"devDependencies":{"vite":"1"}}')
        self.assertEqual({d['name'] for d in deps},{'react','@a/b','vite'})
        self.assertNotIn('password',json.dumps(deps))
        deps=audit.declared_dependencies('pyproject.toml','[project]\ndependencies=["httpx>=1"]\n[project.optional-dependencies]\ntest=["pytest"]\n')
        self.assertEqual({d['name'] for d in deps},{'httpx','pytest'})
    def test_provider_circuit_breaker(self):
        with patch.dict(os.environ,{'AUDIT_API_URL':'https://example.invalid/v1','AUDIT_API_KEY':'fake'}):
            ai=audit.AI('ai','model',5)
            with patch('urllib.request.OpenerDirector.open',side_effect=urllib.error.HTTPError('https://example.invalid',429,'quota',{},None)):
                with self.assertRaises(urllib.error.HTTPError): ai.request({})
                self.assertTrue(ai.blocked)
                with self.assertRaises(RuntimeError): ai.request({})
                self.assertEqual(ai.calls,1)
    def test_static_and_mocked_ai(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); repo=root/'repo'; repo.mkdir(); old=Path.cwd()
            try:
                os.chdir(repo)
                for args in (['init','-q'],['config','user.email','test@example.invalid'],['config','user.name','Test']): subprocess.run(['git',*args],check=True)
                (repo/'app.py').write_text('def run():\n    return 1\n'); (repo/'.env').write_text('NOT_SENT=yes'); (repo/'blob.bin').write_bytes(b'\x00\xff'); (repo/'link').symlink_to('app.py')
                subprocess.run(['git','add','.'],check=True); subprocess.run(['git','commit','-qm','fixture'],check=True)
                with patch.dict(os.environ,{'RUNNER_TEMP':d,'AUDIT_OUTPUT':'static','AUDIT_MODE':'static','AUDIT_REQUIRE_COMPLETE':'false','AUDIT_MAX_CALLS':'40'}): self.assertEqual(audit.main(),0)
                checks=json.loads((root/'static/checksums.json').read_text()); self.assertIn('python-graph.json',checks['files']); self.assertIn('dependencies.json',checks['files']); self.assertTrue((root/'static/python-graph.json').exists()); verify_report.verify(root/'static');
                with self.assertRaises(ValueError): verify_report.verify(root/'static','0'*40)
                rows=json.loads((root/'static/inventory.json').read_text()); states={x['path']:x['status'] for x in rows}
                self.assertEqual(states,{'app.py':'static_only','.env':'excluded_by_policy','blob.bin':'binary_or_unreadable','link':'non_regular_or_submodule'})
                sent=[]
                def mock_request(self,data,synthesis=False):
                    sent.append(data); self.calls+=1
                    result=dict(en='Evidence app.py:1',nl='Bewijs app.py:1')
                    if not synthesis: result.update(symbols=[],edges=[],unresolved=[])
                    return result
                with patch.dict(os.environ,{'RUNNER_TEMP':d,'AUDIT_OUTPUT':'ai','AUDIT_MODE':'ai','AUDIT_MODEL':'test','AUDIT_API_URL':'https://example.invalid/v1','AUDIT_API_KEY':'fake','AUDIT_REQUIRE_COMPLETE':'true','AUDIT_MAX_CALLS':'2'}),patch.object(audit.AI,'request',mock_request): self.assertEqual(audit.main(),2)
                manifest=json.loads((root/'ai/manifest.json').read_text()); self.assertEqual(manifest['ai_calls'],2); self.assertFalse(manifest['processing_gate_passed']); self.assertFalse(manifest['runtime_verified']); self.assertEqual([x.get('path') for x in sent],['app.py',None]); self.assertTrue((root/'ai/nl/architecture.md').exists())
                verify_report.verify(root/'ai')
                (root/'ai/nl/architecture.md').write_text('tampered')
                with self.assertRaises(ValueError): verify_report.verify(root/'ai')
            finally: os.chdir(old)

if __name__=='__main__': unittest.main()
