"""Root only. All traffic and nft operations occur within the M1 lab."""
import json, os, signal, subprocess as sp, sys, tempfile, time
from pathlib import Path

binary = sys.argv[1]
if not __debug__:
    raise SystemExit('Lab checks require Python assertions')
host = ['ip','netns','exec','bst-m1-host']
peer = ['ip','netns','exec','bst-m1-trusted']
queue = '54244'
rows = []

def nft(command):
    sp.run([*host,'nft','-f','-'], input=command+'\n', text=True, check=True)

# One connected flow, fixed 64-byte payload. Wait for receiver drain between batches.
sender = """
import socket,sys,time,os
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.settimeout(3)
s.connect(('10.10.1.2',19000))
print(os.getpid())
for line in sys.stdin:
 n,rate=map(int,line.split())
 start=time.monotonic()
 for i in range(n):
  if rate:
   while time.monotonic()-start<i/rate: pass
  s.send(bytes(64))
 print(time.monotonic()-start)
"""
receiver = """
import socket,sys,select,time
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.bind(('',19000))
print('ready')
n=0
while True:
 ready=select.select([s,sys.stdin],[],[])[0]
 if s in ready:
  s.recv(128)
  last=time.monotonic()
  n+=1
 elif sys.stdin in ready:
  if not sys.stdin.readline(): break
  print(n,last if n else 0)
  n=0
"""

def ask(p, line):
    print(line,file=p.stdin,flush=True)
    return p.stdout.readline().strip()

def batch(n,rate):
    start=time.monotonic()
    elapsed=float(ask(tx,f'{n} {rate}'))
    time.sleep(.35)
    count,last=map(float,ask(rx,'count').split())
    return dict(sent=n,received=int(count),loss=n-int(count),offered_pps=round(n/elapsed),
                delivered_pps=round(count/max(elapsed,last-start)))

def stop(p):
    if p.poll() is None:
        p.terminate()
        try: p.wait(timeout=3)
        except sp.TimeoutExpired: p.kill(); p.wait()

def status():
    return json.loads(sp.check_output([binary,'status','--queue',queue],stderr=sp.DEVNULL))

with tempfile.TemporaryDirectory(dir='/run') as tmp:
    policy=Path(tmp)/'policy'
    policy.write_text(json.dumps(dict(schema_version=1,name='trial',defaults=dict(inbound='drop',outbound='allow'),
        rules=[dict(id=str(i),direction='outbound',protocol='tcp',destination=dict(ports=[100+i]),action='drop') for i in range(100)])))
    children=[]
    sp.run([binary,'lab','create'],check=True,stdout=sp.DEVNULL)
    try:
        for ns,code in [(peer,receiver),(host,sender)]:
            children.append(sp.Popen([*ns,'setpriv','--bounding-set=-all','python3','-u','-c',code],
                                     text=True,stdin=sp.PIPE,stdout=sp.PIPE))
        rx,tx=children
        assert rx.stdout.readline().strip()=='ready'
        pid=int(tx.stdout.readline())
        for mode in ['bare','nft','linear','indexed','logging','shadow','registered']:
            proc=None
            if mode!='bare':
                nft('table ip trial { chain out { type filter hook output priority 0; policy accept;\n'+
                    ('\n'.join(f'tcp dport {100+i} drop' for i in range(100)) if mode=='nft'
                     else f'oifname "lab1" queue num {queue} bypass')+'\n}\n}')
            startup=None
            if mode not in ('bare','nft'):
                args={'indexed':['--indexed'],'logging':['--verbose'],'shadow':['--shadow',policy]}.get(mode,[])
                start=time.monotonic()
                proc=sp.Popen([*host,binary,'run',policy,'--queue',queue,'--enforce',*args],
                    stdout=sp.DEVNULL,env=dict(os.environ,BASTION_APP_PIDS=str(pid) if mode=='registered' else ''))
                children.append(proc)
                for _ in range(150):
                    try: status(); break
                    except sp.CalledProcessError: time.sleep(.02)
                else: raise RuntimeError('listener unavailable')
                startup=round((time.monotonic()-start)*1000,2)
            for rate in [500,0]:
                for trial in range(2):
                    before=status() if proc else None
                    data=batch(200 if rate else 3000,rate)
                    if proc:
                        after=status()
                        data.update(processed=after['counters']['packets']-before['counters']['packets'],
                            overruns=after['receive_overruns']-before['receive_overruns'],
                            event_loss=after['lost_events']-before['lost_events'],
                            peak_kib=int(Path(f'/proc/{proc.pid}/status').read_text().split('VmHWM:')[1].split()[0]))
                    rows.append(dict(mode=mode,rate=rate,trial=trial,startup_ms=startup,**data))
            if mode=='linear':
                proc.send_signal(signal.SIGSTOP)
                try:
                    assert batch(1,0)['received']==0
                    sp.run([*host,'python3','-c', '''
import socket
for _ in range(40):
 s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
 s.settimeout(.2)
 for i in range(100): s.sendto(bytes(64),('10.10.1.2',19000))
'''],check=True,timeout=10)
                    pressure=dict(sent=4001)
                    info=sp.check_output([*host,'cat','/proc/net/netfilter/nfnetlink_queue'],text=True)
                    fields=next(line.split() for line in info.splitlines() if line.split()[0]==queue)
                    assert int(fields[2])>0 and sum(map(int,fields[5:7]))>0,fields
                    pressure.update(queued=int(fields[2]),kernel_drops=int(fields[5]),socket_drops=int(fields[6]))
                finally: proc.send_signal(signal.SIGCONT)
                time.sleep(.5)
                ask(rx,'drain')
                assert batch(5,100)['received']==5
            if proc: stop(proc)
            if mode=='linear': assert batch(5,100)['received']==5
            if mode!='bare': nft('delete table ip trial')
    finally:
        for p in reversed(children): stop(p)
        sp.run([binary,'lab','destroy'],check=True,stdout=sp.DEVNULL)
print(json.dumps(dict(network=rows,pressure=pressure)))
