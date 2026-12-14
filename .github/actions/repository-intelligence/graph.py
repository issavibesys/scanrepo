"""Conservative Python module graph and dependency declarations; never import target code."""
import ast
import json
import re
import tomllib
from pathlib import PurePosixPath

IDENT = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*$')
PACKAGE = re.compile(r'^(?:@[\w.-]+/)?[\w.-]+(?:\[[\w.,-]+\])?$')
REQ = re.compile(r'^([A-Za-z0-9][A-Za-z0-9._-]*(?:\[[\w.,-]+\])?)\s*(?:[<>=!~; ]|$)')

def module_name(path):
    parts=list(PurePosixPath(path).parts)
    if not parts or not parts[-1].endswith('.py'):
        return None
    if len(parts)>1 and parts[0]=='src':
        parts=parts[1:]
    parts[-1]=parts[-1][:-3]
    if parts[-1]=='__init__':
        parts.pop()
    return '.'.join(parts) if parts and all(IDENT.fullmatch(p) for p in parts) else None

def python_graph(sources):
    """Resolve unique module/symbol candidates only; never assert runtime binding."""
    modules={}; trees={}; declarations={}; edges=[]; unresolved=[]
    for path,source in sorted(sources.items()):
        mod=module_name(path)
        if mod is None:
            continue
        try:
            tree=ast.parse(source)
        except (SyntaxError, ValueError, RecursionError):
            unresolved.append(dict(path=path,line=1,reason='parse_failed'))
            continue
        modules.setdefault(mod,[]).append(path)
        trees[path]=(mod,tree)
        declarations[path]={}
        for node in tree.body:
            if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)):
                declarations[path].setdefault(node.name,[]).append(node.lineno)
    def resolve(name, symbol=None):
        paths=modules.get(name,[])
        if len(paths)!=1:
            return None
        target=paths[0]
        if symbol is None:
            return target,None
        lines=declarations[target].get(symbol,[])
        if len(lines)==1:
            return target,lines[0]
        return None
    def absolute(mod,path,node):
        if not node.level:
            return node.module or ''
        package=mod.split('.') if path.endswith('/__init__.py') else mod.split('.')[:-1]
        if node.level>len(package):
            return None
        return '.'.join(package[:len(package)-node.level+1]+([node.module] if node.module else []))
    for path,(mod,tree) in trees.items():
        aliases={}; ambiguous=set()
        # Only unconditional top-level imports are candidates for calls.
        # Any rebinding anywhere conservatively invalidates the alias.
        assigned={n.id for n in ast.walk(tree) if isinstance(n,ast.Name) and isinstance(n.ctx,(ast.Store,ast.Del))}
        assigned.update(n.arg for n in ast.walk(tree) if isinstance(n,ast.arg))
        assigned.update(n.name for n in ast.walk(tree) if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)))
        def bind(alias,value):
            if alias in aliases or alias in assigned:
                ambiguous.add(alias)
            aliases[alias]=value
        def add(source,line,name,symbol=None,kind='import_candidate'):
            resolved=resolve(name,symbol)
            item=dict(path=path,source=source,line=line,kind=kind,certainty='inferred',producer='python_graph',module=name)
            if symbol: item['symbol']=symbol
            if resolved:
                target,target_line=resolved
                item.update(target=target,target_line=target_line,resolution='unique_static_candidate')
                edges.append(item)
            else:
                paths=modules.get(name,[])
                repeated=(symbol is not None and len(paths)==1
                          and len(declarations[paths[0]].get(symbol,[]))>1)
                reason='ambiguous_symbol' if repeated else 'external_ambiguous_or_unresolved'
                item.update(reason=reason,resolution='unresolved')
                unresolved.append(item)
            return resolved
        for node in tree.body:
            if isinstance(node,ast.Import):
                for n in node.names:
                    add(path,node.lineno,n.name)
                    # 'import a.b' binds a, not a.b.
                    bind(n.asname or n.name.split('.')[0],(n.name if n.asname else n.name.split('.')[0],None))
            elif isinstance(node,ast.ImportFrom):
                base=absolute(mod,path,node)
                for n in node.names:
                    if not base or n.name=='*':
                        unresolved.append(dict(path=path,line=node.lineno,reason='relative_or_star_import'))
                        continue
                    sub=base+'.'+n.name
                    if resolve(sub):
                        add(path,node.lineno,sub)
                        bind(n.asname or n.name,(sub,None))
                    else:
                        add(path,node.lineno,base,n.name)
                        bind(n.asname or n.name,(base,n.name))
        # Conditional/local imports can shadow aliases, so reject those aliases.
        top_ids={id(n) for n in tree.body}
        for n in ast.walk(tree):
            if isinstance(n,(ast.Import,ast.ImportFrom)) and id(n) not in top_ids:
                ambiguous.update(a.asname or a.name.split('.')[0] for a in n.names)
        class Visitor(ast.NodeVisitor):
            def __init__(self): self.scope=[]
            def visit_FunctionDef(self,node):
                self.scope.append(node.name); self.generic_visit(node); self.scope.pop()
            visit_AsyncFunctionDef=visit_FunctionDef
            visit_ClassDef=visit_FunctionDef
            def visit_Call(self,node):
                ref=node.func; parts=[]
                while isinstance(ref,ast.Attribute):
                    parts.append(ref.attr); ref=ref.value
                if isinstance(ref,ast.Name) and ref.id in aliases and ref.id not in ambiguous:
                    base,symbol=aliases[ref.id]
                    tail=list(reversed(parts))
                    if symbol and not tail:
                        add(path+'::'+'.'.join(self.scope) if self.scope else path,node.lineno,base,symbol,'call_candidate')
                    elif not symbol and tail:
                        add(path+'::'+'.'.join(self.scope) if self.scope else path,node.lineno,'.'.join([base,*tail[:-1]]),tail[-1],'call_candidate')
                self.generic_visit(node)
        Visitor().visit(tree)
    return dict(schema_version=1,language='python',modules=modules,edges=edges,unresolved=unresolved,limitations=['unique static candidates, not runtime call graph','dynamic binding, namespace roots, decorators, conditional imports and reexports may be unresolved'])

def declared_dependencies(path,source):
    """Return names and scope only; never copy URL or potentially sensitive values."""
    name=PurePosixPath(path).name
    result=[]
    def add(pkg,scope):
        if isinstance(pkg,str) and PACKAGE.fullmatch(pkg):
            result.append(dict(path=path,name=pkg,scope=scope,certainty='declared',version='not_resolved'))
    try:
        if name=='package.json':
            data=json.loads(source)
            if not isinstance(data,dict): return []
            for scope in ('dependencies','devDependencies','peerDependencies','optionalDependencies'):
                values=data.get(scope,{})
                if isinstance(values,dict):
                    for pkg in values: add(pkg,scope)
        elif name=='pyproject.toml':
            data=tomllib.loads(source)
            project=data.get('project',{})
            if not isinstance(project,dict): return []
            values=project.get('dependencies',[])
            groups=project.get('optional-dependencies',{})
            def parse(values,scope):
                if isinstance(values,list):
                    for item in values:
                        if isinstance(item,str) and (match:=REQ.match(item)): add(match.group(1),scope)
            parse(values,'runtime')
            if isinstance(groups,dict):
                for scope,values in groups.items(): parse(values,'optional:'+scope if PACKAGE.fullmatch(scope) else 'optional')
            build=data.get('build-system',{})
            if isinstance(build,dict): parse(build.get('requires',[]),'build')
        elif re.fullmatch(r'requirements[^/]*\.txt',name):
            for line in source.splitlines():
                if (match:=REQ.match(line.strip())): add(match.group(1),'requirements')
    except (ValueError,TypeError,AttributeError,RecursionError):
        return []
    return result
