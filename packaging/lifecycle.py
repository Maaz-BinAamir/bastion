"""Non-root only. No maintainer scripts, no service activation, private dpkg database."""
import json, os, shutil, sqlite3, subprocess as sp, sys, tempfile, time
from pathlib import Path
from contextlib import closing

if not os.getuid() or not __debug__:
    raise SystemExit('run unprivileged with assertions enabled')
dist=Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory() as tmp:
    root=Path(tmp)/'root'
    registry=root/'var/lib/dpkg'
    registry.mkdir(parents=True)
    (registry/'status').touch()
    def dpkg(*args):
        sp.run(['dpkg','--log='+str(root/'dpkg.log'),'--root='+str(root),'--force-not-root','--force-depends',*args],check=True)
    dpkg('-i',dist/'bastion-1.deb')
    b=root/'usr/bin/bastion'
    tool=root/'usr/lib/bastion/storage'
    conf=root/'etc/bastion/bastion.json'
    policy=root/'etc/bastion/policies/workstation.json'
    settings=json.loads(conf.read_text())
    assert settings['mode']=='monitor' and settings['updates']['check_enabled']==False
    settings['dashboard']['enabled']=False
    conf.write_text(json.dumps(settings))
    home=root/'var/lib/bastion'
    admin=home/'admin'
    db=admin/'admin.sqlite'
    guard=home/'checkpoints'
    cmd=[b,'--config',conf]
    def boot(first):
        children=[]
        try:
            children.append(sp.Popen([*cmd,'guard',guard,'--uid',str(os.getuid()),*(['--init',policy] if first else [])]))
            time.sleep(.25)
            m=sp.Popen([*cmd,'manage',admin,guard/'guard.sock',*(['--setup'] if first else [])],stdin=sp.PIPE)
            children.append(m)
            if first: m.stdin.write(os.urandom(24).hex().encode()+b'\n')
            m.stdin.close()
            for _ in range(80):
                time.sleep(.1)
                r=sp.run([b,'admin',admin],capture_output=True,input=b'{"op":"status"}')
                if not r.returncode:
                    assert json.loads(r.stdout)['verified']>0
                    return
            raise RuntimeError(r.stderr)
        finally:
            for child in reversed(children):
                child.terminate()
                child.wait(timeout=5)
    boot(True)
    secret=(admin/'admin.phc').read_bytes()
    snapshot=guard/'snapshot'
    checkpoint=json.loads(snapshot.read_text())['checkpoint']
    def storage(action,file,ok=True):
        result=sp.run([tool,action,admin,file,checkpoint],capture_output=True)
        assert (result.returncode==0)==ok,result.stderr
    backup=Path(tmp)/'backup'
    storage('backup',backup)
    assert secret not in backup.read_bytes()
    incomplete=Path(tmp)/'incomplete'
    shutil.copyfile(backup,incomplete)
    with closing(sqlite3.connect(incomplete)) as cx:
        cx.execute('DROP TABLE approved')
    before=db.read_bytes()
    storage('restore',incomplete,False)
    assert db.read_bytes()==before
    dpkg('-i',dist/'bastion-2.deb')
    assert json.loads(conf.read_text())==settings
    storage('migrate',Path(tmp)/'automatic')
    before=db.read_bytes()
    storage('migrate',Path(tmp)/'duplicate',False)
    assert db.read_bytes()==before
    with closing(sqlite3.connect(db)) as cx:
        cx.execute('pragma user_version=99')
    storage('migrate',Path(tmp)/'future',False)
    storage('restore',backup)
    with closing(sqlite3.connect(db)) as cx:
        assert cx.execute('pragma user_version').fetchone()==(2,)
        assert not cx.execute("select name from sqlite_master where name='traffic_flow_time'").fetchone()
        cx.execute("insert into audit values(999,'{}','broken')")
        cx.commit()
    storage('backup',Path(tmp)/'divergent',False)
    storage('restore',backup)
    boot(False)
    dpkg('--remove','bastion')
    assert not b.exists() and conf.exists() and db.exists() and snapshot.exists()
    def purge(confirm):
        listing='Delete settings, policies, guard snapshot, credentials, tests, profiles, history and audit'
        if confirm!=listing: return False
        dpkg('--purge','bastion')
        assert home.resolve()==Path(tmp)/'root/var/lib/bastion'
        shutil.rmtree(home)
        return True
    assert not purge('') and db.exists()
    assert purge('Delete settings, policies, guard snapshot, credentials, tests, profiles, history and audit')
    assert not conf.exists() and not home.exists() and backup.exists()
    print('PASS private install, upgrade, migration refusal, restore, removal and explicit purge')
