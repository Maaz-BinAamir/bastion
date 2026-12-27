"""Use only the private topology created by Bastion lab create."""
import json
import os
import pwd
import subprocess as sp
import sys
import tempfile
import time
from pathlib import Path

binary, user = sys.argv[1:3]
uid = pwd.getpwnam(user).pw_uid
assert uid and os.getuid() == 0
host = ['ip','netns','exec','bst-m1-host']
unprivileged = ['runuser','-u',user,'--',binary]
def lab(action):
    sp.run([binary,'lab',action],check=True)

def ping(expected):
    r=sp.run(['ip','netns','exec','bst-m1-trusted','ping','-c1','-W1','10.10.1.1'],stdout=sp.DEVNULL)
    assert r.returncode==(0 if expected else 1),r

def cli(op='status',**args):
    return json.loads(sp.run([*unprivileged,'admin',admin],input=json.dumps(dict(op=op,**args)),
                             text=True,capture_output=True,check=True).stdout)

with tempfile.TemporaryDirectory(dir='/run') as tmp:
    root=Path(tmp)
    root.chmod(0o711)
    admin=root/'admin'
    admin.mkdir(mode=0o700)
    os.chown(admin,uid,-1)
    config=root/'config'
    config.write_text(json.dumps(dict(schema_version=1,mode='enforce',activation=dict(confirmation_timeout_seconds=3))))
    config.chmod(0o644)
    procs=[]
    lab('create')
    try:
        procs.append(sp.Popen([*host,binary,'--config',config,'guard',root/'state','--init','examples/policies/m1.json','--uid',str(uid),'--queue','54242']))
        time.sleep(.4)
        m=sp.Popen([*host,*unprivileged,'--config',config,'manage',admin,root/'state/guard.sock','--setup'],stdin=sp.PIPE)
        procs.append(m)
        password=os.urandom(24).hex()
        m.stdin.write(password.encode()+b'\n')
        m.stdin.close()
        time.sleep(.6)
        s=cli()
        assert s['settings']['mode']=='enforce'
        sp.run([*host,'nft','-f','-'],text=True,check=True,input="""table ip bastion_managed {
 chain incoming { type filter hook input priority 0; policy accept; iifname "lab*" queue num 54242 bypass
 }
 chain outgoing { type filter hook output priority 0; policy accept; oifname "lab*" queue num 54242 bypass
 }
}
""")
        if len(sys.argv)==5 and sys.argv[3]=='--expanded':
            from mixed_eval import exercise
            exercise(cli, host, password, sys.argv[4], admin)
            sys.exit()
        if len(sys.argv)==5 and sys.argv[3]=='--scale':
            from scale_eval import measure
            measure(cli, sys.argv[4])
            sys.exit()
        if len(sys.argv)==4:
            from response import exercise
            exercise(cli, host, password, sys.argv[3])
            sys.exit()
        def ticks():
            fields=Path(f'/proc/{procs[0].pid}/stat').read_text().rsplit(')',1)[1].split()
            return int(fields[11])+int(fields[12])
        begin=time.monotonic()
        initial=ticks()
        time.sleep(3)
        delta=ticks()-initial
        print('Idle guard CPU percent',round(100*delta/os.sysconf('SC_CLK_TCK')/(time.monotonic()-begin),3),
              'ticks',delta,'ticks per second',os.sysconf('SC_CLK_TCK'))
        ping(True)
        v=cli('preview',base=s['version'],policy=json.load(open('examples/m3/base.json')))
        begin=time.monotonic()
        p=cli('activate',id=v['id'],approve=True)
        elapsed=(time.monotonic()-begin)*1000
        actual=json.loads(sp.check_output([*host,binary,'status','--queue','54242']))
        assert actual['version']==p['version']!=s['version']
        print('CLI activation through publication ms',round(elapsed,2))
        ping(False)
        time.sleep(.6)
        events=cli('traffic')
        assert any(e['version']==p['version'] and e['decision']['applied']=='drop' for e in events)
        (admin/'admin.sqlite').rename(admin/'offline')
        time.sleep(2)
        ping(True)
        assert 'degraded' in cli()['storage']
        (admin/'offline').rename(admin/'admin.sqlite')
        time.sleep(.7)
        assert cli()['version']==s['version']
        assert any(e['decision']['rule']=='trusted-ping' for e in cli('traffic'))
        assert any(r['event'].get('audit_gap') for r in cli('audit')['records'])
        print('PASS managed namespace allow, provisional drop, offline timeout, restored allow, telemetry and audit')
    finally:
        for p in reversed(procs):
            p.terminate()
            p.wait(timeout=6)
        lab('destroy')
