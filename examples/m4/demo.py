import json, os, sys, time, tempfile, subprocess as sp, socket, http.client, sqlite3
from pathlib import Path

binary = str(Path(sys.argv[1]).resolve())
password = 'disposable-rehearsal'
base = json.load(open('examples/m3/base.json'))
candidate = json.load(open('examples/m3/candidate.json'))
failed = json.load(open('examples/m2/candidate.json'))
children = []
def start(*args, setup=False):
    proc = sp.Popen([binary,'--config',config,*args], stdin=sp.PIPE)
    children.append(proc)
    if setup:
        proc.stdin.write((password+'\n').encode())
    proc.stdin.close()
    return proc

def cli(op='status',ok=True,**kwargs):
    r = sp.run([binary,'admin',admin,'--json'],input=json.dumps(dict(op=op,**kwargs)),text=True,capture_output=True)
    assert (r.returncode==0)==ok,(op,r.stdout[:400],r.stderr)
    return json.loads(r.stdout)

def web(op,ok=True,**kwargs):
    for i in range(30):
        http.request('POST','/api/v1',json.dumps(dict(op=op,**kwargs)),headers)
        r=http.getresponse()
        data=json.loads(r.read())
        if r.status!=503: break
        time.sleep(.1)
    assert (r.status==200)==ok,(r.status,data)
    return data

def preview(policy):
    return cli('preview',policy=policy,base=cli()['version'])

def apply(v,**extra):
    return cli('activate',id=v['id'],approve=True,**extra)

def guard(init=False):
    proc=start('guard',state,'--uid',str(os.getuid()),*(['--init',initial] if init else []))
    time.sleep(.2)
    assert proc.poll() is None
    return proc

def manager(init=False):
    proc=start('manage',admin,state/'guard.sock',*(['--setup'] if init else []),setup=init)
    for _ in range(100):
        time.sleep(.05)
        if proc.poll()!=None: raise RuntimeError('manager exited')
        if (admin/'admin.sock').exists():
            try:
                if cli().get('version'): return proc
            except AssertionError: pass
    raise RuntimeError('startup timeout')

def stop(p):
    p.terminate()
    p.wait(timeout=5)

with tempfile.TemporaryDirectory() as tmp:
    d=Path(tmp)
    config,admin,state,initial=[d/x for x in ['config','admin','guard','initial']]
    with socket.socket() as probe:
        probe.bind(('127.0.0.1',0))
        port=probe.getsockname()[1]
    browser='--browser' in sys.argv
    config.write_text(json.dumps(dict(schema_version=1,dashboard=dict(enabled=True,host='127.0.0.1',port=port),activation=dict(confirmation_timeout_seconds=30 if browser else 3))))
    initial.write_text(json.dumps(base))
    try:
        g=guard(True)
        m=manager(True)
        http=http.client.HTTPConnection('127.0.0.1',port,timeout=10)
        origin='http://127.0.0.1:'+str(port)
        http.request('GET','/')
        assert b'Bastion' in http.getresponse().read()
        if '--protected' in sys.argv or '--intelligence' in sys.argv:
            def restart():
                global m
                stop(m)
                m=manager()
            if '--intelligence' in sys.argv:
                from intelligence import run
                run(cli, admin, password, origin, browser, restart)
            else:
                from protected import run
                run(cli,admin,password,origin,sys.argv[sys.argv.index('--protected')+1],browser,restart)
            sys.exit()
        if browser:
            sp.run(['node.exe' if os.getenv('WSL_DISTRO_NAME') else 'node','dashboard/smoke.mjs',origin],check=True)
            assert cli()['outcome']=='rollback'
            assert any(r['actor']=='dashboard' for r in cli('audit')['records'])
            print('Browser activation and rollback verified via CLI')
            sys.exit()
        headers={'origin':origin,'content-type':'application/json'}
        web('status',False)
        web('login',False,password='wrong')
        time.sleep(1.1)
        auth=web('login',password=password)
        headers['x-session']=auth['session']
        web('status',False)
        headers['x-csrf']=auth['csrf']
        first=cli()
        assert first==web('status')
        assert web('preview',False,base='stale',policy=base)['code']=='stale'
        cli('preview',False,base=first['version'],policy=dict(base,bad=True))
        stale=preview(candidate)
        assert 'permission expansion' in stale['risks']
        opened=dict(base,defaults=dict(inbound='allow',outbound='allow'))
        v=web('preview',base=first['version'],policy=opened)
        assert 'directional default' in v['risks']
        assert 'active administrative connection' in v['risks'],v['risks']
        cli('activate',False,id=v['id'])
        p=apply(v,immediate=True)
        assert p['pending']
        web('confirm',id=v['id'])
        cli('activate',False,id=stale['id'],approve=True)
        cli('activate',False,id=v['id'],approve=True)
        close=preview(base)
        assert {'possible broad drop','possible loss of administrative access'}<=set(close['risks'])
        bad=preview(failed)
        assert 'assertion override' in bad['risks']
        cli('activate',False,id=bad['id'],approve=True,reason='reviewed')
        apply(bad,password=password,reason='reviewed in lab')
        web('rollback',id=bad['id'])
        assert cli('audit')==web('audit')
        print('PASS authentication, CSRF, parity, stale approval, six triggers, override, confirmation and rollback')
        stop(g)
        g=guard()
        assert cli()['active']==opened
        apply(preview(base))
        stop(g)
        g=guard()
        assert cli()['active']==opened and cli()['pending']==None
        print('PASS confirmed recovery and pending restart')
        temp=dict(base,rules=[dict(candidate['rules'][0],expires_at=int(time.time())+2)])
        p=apply(preview(temp))
        cli('confirm',id=p['id'])
        p=apply(preview(opened))
        stop(m)
        time.sleep(3.2)
        m=manager()
        s=cli()
        assert s['active']==temp and s['expired']==['service'] and s['settings']==first['settings']
        facts=dict(src='10.0.0.1',dst='10.0.0.2',sport=5000,dport=8000,direction='inbound',protocol='tcp',interface='lo',state='new',icmp_type=0,icmp_code=0)
        assert cli('simulate',input=facts)['decision']['action']=='drop'
        print('PASS timeout without management, settings and expiry')
        p=apply(preview(opened))
        db=admin/'admin.sqlite'
        db.rename(d/'offline')
        assert 'degraded' in cli()['storage']
        cli('confirm',False,id=p['id'])
        time.sleep(3.2)
        assert cli()['active']==temp
        (d/'offline').rename(db)
        assert any(r['event'].get('audit_gap') for r in cli('audit')['records'])
        with sqlite3.connect(db) as conn:
            conn.execute('ALTER TABLE approved RENAME TO unavailable')
        assert 'degraded' in cli()['storage']
        cli('preview',False,base=s['version'],policy=candidate)
        with sqlite3.connect(db) as conn:
            conn.execute('ALTER TABLE unavailable RENAME TO approved')
        review=cli('suggest',policy=candidate)['suggestions'][0]
        cli('approve',id=review['id'],expected=review['review']['proposed'])
        pending_review=preview(candidate)
        assert pending_review['tests']['results']
        with sqlite3.connect(db) as conn:
            conn.execute("INSERT INTO traffic VALUES(1,'old','{}')")
            conn.execute("CREATE TRIGGER refuse BEFORE INSERT ON audit BEGIN SELECT RAISE(FAIL,'audit unavailable'); END")
        cli('activate',False,id=pending_review['id'],approve=True)
        assert cli()['active']==temp
        with sqlite3.connect(db) as conn:
            conn.execute('DROP TRIGGER refuse')
        deadline = time.monotonic() + 5
        while True:
            with sqlite3.connect(db) as conn:
                if not conn.execute("SELECT 1 FROM traffic WHERE flow='old'").fetchone():
                    assert conn.execute('SELECT count(*) FROM approved').fetchone()[0]==1
                    break
            assert time.monotonic() < deadline, 'expired traffic was not pruned after audit recovery'
            time.sleep(.1)
        start=int(time.time())-600
        with sqlite3.connect(db) as conn:
            conn.executemany("INSERT INTO traffic VALUES(?,'pressure',?)",(
                (start+i%8,json.dumps(dict(at=start+i%8,evidence=dict(input=dict(dst='fixture')))))
                for i in range(4097)))
        cli('train',False,approve=True,start=start,end=start+7)
        with sqlite3.connect(db) as conn:
            conn.execute("DELETE FROM traffic WHERE rowid=(SELECT max(rowid) FROM traffic)")
        assert len(cli('train',approve=True,start=start,end=start+7)['profiles'])==2
        with sqlite3.connect(db) as conn:
            conn.execute("DELETE FROM traffic WHERE flow='pressure'")
        for n in [0,50]:
            for i in range(n):
                begin=start+8*(1+i)
                with sqlite3.connect(db) as conn:
                    conn.executemany("INSERT INTO traffic VALUES(?,'pressure',?)",(
                        (at,json.dumps(dict(at=at,evidence=dict(input=dict(dst='fixture')))))
                        for at in range(begin,begin+8)))
                review = cli('review_baseline', scope='host', start=begin, end=begin+7)
                cli('refresh_baseline', approve=True, password=password, id=review['id'],
                    scope='host', start=begin, end=begin+7)
            t=time.monotonic()
            for _ in range(10): status=cli()
            print('audit records',status['verified'],'mean status ms',round((time.monotonic()-t)*100,2),'db bytes',db.stat().st_size)
        with sqlite3.connect(db) as conn:
            tip=conn.execute('SELECT max(seq) FROM audit').fetchone()[0]
            import hashlib
            prev=conn.execute('SELECT digest FROM audit WHERE seq=?',(tip,)).fetchone()[0]
            body=json.dumps(dict(seq=tip+1,previous=prev,event='pending'),sort_keys=True,separators=(',',':'))
            conn.execute('INSERT INTO audit VALUES(?,?,?)',(tip+1,body,hashlib.sha256(body.encode()).hexdigest()))
        assert 'degraded' in cli()['storage']
        cli('preview',False,base=s['version'],policy=base)
        with sqlite3.connect(db) as conn:
            conn.execute('DELETE FROM audit WHERE seq=?',(tip+1,))
        assert len(cli('intelligence')['profiles'])==2
        print('PASS event limit, profile recovery and divergent audit tail')
        print('PASS audit write refusal and independent traffic pruning')
        with sqlite3.connect(db) as conn:
            conn.execute("UPDATE audit SET body='{}' WHERE seq=1")
        assert 'degraded' in cli()['storage']
        cli('preview',False,base=s['version'],policy=base)
        print('PASS storage failure, audit gap, managed regression and tamper detection')
    finally:
        for p in reversed(children):
            if p.poll()==None: stop(p)

