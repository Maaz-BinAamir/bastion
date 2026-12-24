"""Use only the private topology created by Bastion lab create."""
import json
import os
import pwd
import subprocess as sp
import sys
import tempfile
import time
from pathlib import Path

binary, user = sys.argv[1:]
uid = pwd.getpwnam(user).pw_uid
assert uid and os.getuid() == 0
host = ['ip','netns','exec','bst-m1-host']
unprivileged = ['runuser','-u',user,'--',binary]
def lab(action):
    sp.run([binary,'lab',action],check=True)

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
        import hashlib
        client=sp.Popen([*host,'setpriv','--bounding-set=-all','python3','-u','-c',"""
import sys,socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.connect(('10.10.1.2',19000))
import os
print(os.getpid())
for line in sys.stdin:
 for _ in range(int(line)): s.send(b'x')
 print('sent')
"""],stdin=sp.PIPE,stdout=sp.PIPE,text=True)
        procs.append(client)
        sink=sp.Popen(['ip','netns','exec','bst-m1-trusted','python3','-c',"import socket,time;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(('',19000));time.sleep(120)"])
        procs.append(sink)
        time.sleep(.4)
        pid=int(client.stdout.readline())
        exe=Path(f'/proc/{pid}/exe').resolve()
        app=dict(path=str(exe),sha256=hashlib.sha256(exe.read_bytes()).hexdigest(),uid=0)
        policy=json.load(open('examples/m5/policy.json'))
        policy['application_groups']['clients']=[app]
        init=root/'init'
        init.write_text(json.dumps(policy))
        procs.append(sp.Popen([*host,binary,'--config',config,'guard',root/'state','--init',init,'--uid',str(uid),'--queue','54242'],env=dict(os.environ,BASTION_APP_PIDS=str(pid))))
        time.sleep(.4)
        m=sp.Popen([*host,*unprivileged,'--config',config,'manage',admin,root/'state/guard.sock','--setup'],stdin=sp.PIPE)
        procs.append(m)
        m.stdin.write(os.urandom(24).hex().encode()+b'\n')
        m.stdin.close()
        time.sleep(2)
        s=cli()
        assert s['settings']['mode']=='enforce'
        sp.run([*host,'nft','-f','-'],text=True,check=True,input="""table ip bastion_managed {
 chain incoming { type filter hook input priority 0; policy accept; iifname "lab*" queue num 54242 bypass
 }
 chain outgoing { type filter hook output priority 0; policy accept; oifname "lab*" queue num 54242 bypass
 }
}
""")
        delays=[]
        times=[]
        labels={27,30,33,38}
        counts=[10 if i in labels else 1+i%3 for i in range(40)]
        for i,n in enumerate(counts):
            while True:
                t=time.time()
                if (not times or int(t)>times[-1]) and .1<t%1<.45:
                    break
                time.sleep(.02)
            times.append(int(t))
            print(n,file=client.stdin,flush=True)
            assert client.stdout.readline().strip()=='sent'
            if i in labels:
                deadline=time.monotonic()+1.5
                while len(cli('intelligence')['alerts'])==len(delays):
                    assert time.monotonic()<deadline
                    time.sleep(.03)
                delays.append(round((time.time()-t)*1000))
            if i==2:
                time.sleep(.6)
                assert cli('traffic')[0]['decision']['rule']=='client',cli('traffic')[0]
            if i==24:
                assert len(cli('train',approve=True,start=times[0],end=times[23])['profiles'])==3
        time.sleep(1)
        events=cli('traffic')+cli('traffic',offset=100)
        assert all(e['decision']['applied']=='allow' and e['decision']['rule']=='client' for e in events)
        rows=[dict(at=times[i],packets=sum(e['at']==times[i] for e in events),anomaly=i in labels) for i in range(40)]
        assert [r['packets'] for r in rows]==counts,rows
        report=cli('intelligence')
        assert len(report['alerts'])==4 and all(len(a)==3 for a in report['alerts']),report
        print(json.dumps(cli('compare',dataset=rows)))
        print('PASS registered UDP, 3 profiles, 12 advisory alerts, 40 observed windows')
        print('alert poll latency ms',delays)
        m.terminate()
        m.wait(timeout=6)
        m=sp.Popen([*host,*unprivileged,'--config',config,'manage',admin,root/'state/guard.sock'])
        procs.append(m)
        time.sleep(1)
        assert cli('intelligence')['profiles']==report['profiles']
        policy['application_groups']['clients'][0]['sha256']='0'*64
        v=cli('preview',base=s['version'],policy=policy)
        assert v['sample']['affected']
        cli('activate',id=v['id'],approve=True)
        client.stdin.write("1\n")
        client.stdin.flush()
        sp.run([*host,'python3','-c',"import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.sendto(b'x',('10.10.1.2',19000))"])
        time.sleep(.8)
        last=cli('traffic')[:2]
        assert {e['decision']['reason'] for e in last}=={'changed_identity','unknown_identity'},last
        assert all(e['decision']['applied']=='drop' for e in last)
        print('PASS changed and unavailable identity blocked')
    finally:
        for p in reversed(procs):
            p.terminate()
            p.wait(timeout=6)
        lab('destroy')
