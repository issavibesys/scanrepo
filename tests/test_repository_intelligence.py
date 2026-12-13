import importlib.util
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('audit',ROOT/'.github/actions/repository-intelligence/audit.py')
audit=importlib.util.module_from_spec(spec); spec.loader.exec_module(audit)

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
    def test_static_and_mocked_ai(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); repo=root/'repo'; repo.mkdir(); old=Path.cwd()
            try:
                os.chdir(repo)
                for args in (['init','-q'],['config','user.email','test@example.invalid'],['config','user.name','Test']): subprocess.run(['git',*args],check=True)
                (repo/'app.py').write_text('def run():\n    return 1\n'); (repo/'.env').write_text('NOT_SENT=yes'); (repo/'blob.bin').write_bytes(b'\x00\xff'); (repo/'link').symlink_to('app.py')
                subprocess.run(['git','add','.'],check=True); subprocess.run(['git','commit','-qm','fixture'],check=True)
                with patch.dict(os.environ,{'RUNNER_TEMP':d,'AUDIT_OUTPUT':'static','AUDIT_MODE':'static','AUDIT_REQUIRE_COMPLETE':'false','AUDIT_MAX_CALLS':'40'}): self.assertEqual(audit.main(),0)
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
            finally: os.chdir(old)

if __name__=='__main__': unittest.main()
