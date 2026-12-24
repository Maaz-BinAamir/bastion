"""Run from repository root. Inputs are synthetic except optional normalized counts."""
import argparse, csv, hashlib, html, json, platform, random, subprocess, tempfile, time
from pathlib import Path
from html.parser import HTMLParser

if not __debug__:
    raise SystemExit('Report validation requires Python assertions')
parser = argparse.ArgumentParser()
parser.add_argument('binary')
parser.add_argument('output', type=Path)
parser.add_argument('--network', type=Path)
parser.add_argument('--public-counts', type=Path)
args = parser.parse_args()
seed = 54242
sizes = [10,100,1000,10000]
base = Path('examples/m3/base.json')
history = Path('examples/m3/history.jsonl')
out = args.output
out.mkdir(parents=True,exist_ok=False)
def run(*cmd):
    return json.loads(subprocess.check_output([args.binary,*cmd]))

def rule(name, port, action='drop', **extra):
    return dict(direction='outbound',protocol='udp',id=name,
                destination=dict(ports=[port]),action=action,**extra)

# Oracle applies to non-reply, new outbound UDP. Define labels before generation.
cases = {
    'correct': ([],None,None),
    'intentional': ([rule('dns',53)],None,53),
    'history': ([rule('dns',53)],'verdict',None),
    'boundary': ([rule('range',[8000,8010])],'verdict',None),
    'ordering': ([rule('wide',[50,60]),rule('exception',53,'allow')],'shadowing',None),
    'redundant': ([rule('noop',99,'allow')],'redundancy',None),
    'overlap': ([rule('deny',[70,80]),rule('permit',[75,85],'allow')],'opposing_actions',range(70,81)),
    'expired': ([rule('permit',53,'allow',expires_at=1600000000),rule('deny',53)],'verdict',None),
    'excess': ([], 'assertion', 22)
}
def expected(port,denied,padding=0):
    return 'drop' if (port in denied if isinstance(denied,range) else port==denied) or 20000<=port<20000+padding else 'allow'

def compare(folder,name,size,trial):
    rules,label,denied=cases[name]
    p=json.loads(base.read_text())
    p['rules']=rules.copy()
    if name=='excess':
        assertion=rule('block',22)
        del assertion['action']
        p['assertions']=[dict(assertion,expected='drop',state='new')]
    if size:
        ports=list(range(20000,20000+size-len(rules)))
        random.Random(seed).shuffle(ports)
        p['rules'] += [rule(str(i),i) for i in ports]
    path=folder/'policy'
    path.write_text(json.dumps(p,separators=(',',':')))
    start=time.perf_counter_ns()
    a=run('analyze',path)
    mid=time.perf_counter_ns()
    h=run('history',path,history)
    then=time.perf_counter_ns()
    g=run('suggest',path,'--previous',base,'--db',folder/'db')
    end=time.perf_counter_ns()
    findings={f['class'] for f in a['findings']}
    if a['assertions']['failures']: findings.add('assertion')
    static=label in findings if label else bool(findings)
    replay=any(e['replayed']['action']!=expected(53,denied) for e in h['events'])
    probes=[r['review'] for r in g['suggestions']]
    udp=[r for r in probes if not r['reply'] and r['input']['direction']=='outbound'
         and r['input']['protocol']=='udp' and r['input']['state']=='new']
    generated=any(r['proposed']!=expected(r['input']["dport"],denied,max(0,size-len(rules))) for r in udp)
    hit=[static,replay,generated]
    complete=[a['complete_grid'],h['status']=='complete',g['complete']]
    targets={22,53,70,75,80,85,7999,8000,8010,8011}
    exercised={r['input']['dport'] for r in udp}
    rows=[]
    for method,found,done,ns,count in zip(['static','replay','generated','combined'],
            hit+[any(hit)],complete+[all(complete)],[mid-start,then-mid,end-then,end-start],
            [a['samples'],len(h['events']),len(udp),None]):
        result=('detected' if label else 'false_positive') if found else (
            'inconclusive' if not done else 'missed' if label else 'clean')
        rows.append(dict(case=name,rules=len(p['rules']),trial=trial,method=method,
            version=h['version'],fault=label,regression=name in ('history','boundary','ordering','expired','excess'),
            result=result,complete=done,additional=bool(any(hit) and not found and label),
            ports_hit={'replay':1,'generated':len(targets & exercised),'combined':len(targets & (exercised|{53}))}.get(method),
            ports_total=None if method=='static' else len(targets),
            ms=round(ns/1e6,3),samples=count))
    return rows

def network(path):
    if not path: return [],{}
    data=json.loads(path.read_text())
    modes=['bare','nft','linear','indexed','shadow','logging','registered']
    required={(m,r,t) for m in modes for r in (500,0) for t in range(2)}
    rows=data['network']
    for row in rows:
        assert type(row['trial']) is int and type(row['rate']) is int
        required.remove((row['mode'],row['rate'],row['trial']))
        assert set(row)<=set('mode rate trial sent received loss offered_pps delivered_pps startup_ms processed overruns event_loss peak_kib'.split())
        assert all(type(v) in (int,float) or v is None for k,v in row.items() if k!='mode')
        assert row['loss']==row['sent']-row['received']>=0
    assert not required
    return rows,{k:int(data['pressure'][k]) for k in ('queued','kernel_drops','socket_drops','sent')}

def table(title,rows):
    if not rows: return ''
    keys=list(dict.fromkeys(k for row in rows for k in row))
    file=out/(title+'.csv')
    with file.open('w',newline='') as f:
        writer=csv.DictWriter(f,keys)
        writer.writeheader()
        writer.writerows(rows)
    with file.open() as f:
        assert list(csv.DictReader(f))==[{k:str(r.get(k) if r.get(k)!=None else '') for k in keys} for r in rows]
    def tr(values,tag):
        return '<tr>'+''.join(f'<{tag}>{html.escape(str(v))}</{tag}>' for v in values)+'</tr>'
    return '<h2>'+title.title()+'</h2><div><table>'+tr(keys,'th')+''.join(
        tr([r.get(k) if r.get(k)!=None else '—' for k in keys],'td') for r in rows)+'</table></div>'

net,pressure=network(args.network)
measurements=[]
with tempfile.TemporaryDirectory() as tmp:
    folder=Path(tmp)
    for trial in range(2):
        for name in cases:
            measurements+=compare(folder,name,0,trial)
        for size in sizes:
            measurements+=compare(folder,'boundary',size,trial)
    rng=random.Random(seed)
    workload=folder/'workload'
    workload.write_text(json.dumps([dict(at=1700000000+i,packets=rng.randint(2,12)+(9 if i>=300 and i%13==0 else 0),
                                          anomaly=i>=300 and i%13==0) for i in range(500)]))
    detectors=[]
    for name,path in [('schedule',Path('examples/m5/counts.json')),('noisy',workload),('public',args.public_counts)]:
        if path:
            result=run('compare',path)
            for model in ['statistical','isolation_forest']:
                detectors.append(dict(dataset=name,model=model,**dict(zip(['train','tune','test'],result['split'])),
                                      **result[model]))
engine=[dict(trial=t,**run('bench','--iterations','10000','--rules',str(n),*flag))
        for n in sizes for t in range(2) for flag in [[],['--indexed']]]
summary=[]
for method in ['static','replay','generated','combined']:
    unique=[r for r in measurements if r['trial']==0 and r['method']==method]
    totals={k:sum(r['result']==k for r in unique) for k in ['detected','missed','inconclusive','clean','false_positive']}
    regressions=[r for r in unique if r['regression']]
    summary.append(dict(method=method,**totals,regressions=len(regressions),
        regression_rate=round(sum(r['result']=='detected' for r in regressions)/len(regressions),3)))
env=dict(scenario=1,seed=seed,trials=2,unix=int(time.time()),kernel=platform.release(),
         distro=platform.freedesktop_os_release()['PRETTY_NAME'],arch=platform.machine(),python=platform.python_version(),binary=hashlib.sha256(Path(args.binary).read_bytes()).hexdigest(),
         workload='One connected IPv4 UDP flow, 64 bytes, 100 TCP drops except bare, verbose only in logging',
         exclusions=([] if net else ['network'])+([] if args.public_counts else ['public data']))
tables=dict(summary=summary,analysis=measurements,engine=engine,network=net,detectors=detectors)
report=dict(environment=env,pressure=pressure,**tables)
file=out/'report.json'
file.write_text(json.dumps(report,indent=2,allow_nan=False))
assert json.loads(file.read_text())==report
page="""<!doctype html><meta charset=utf-8><title>Bastion trials</title>
<style>body{font:15px system-ui;margin:4%;background:#101922;color:#ebf3fb}
h2,meter{color:#78e0c1}div{overflow:auto}table{border-collapse:collapse}
td,th{padding:8px;text-align:left;border-bottom:1px solid #374854}th{color:#9bbad5}
meter{width:240px;margin-right:12px}pre{white-space:pre-wrap}</style>
<h1>Bastion · IPv4 evaluation</h1><p>Regression detection across labeled cases, counting incomplete misses in the denominator</p>"""
for r in summary:
    page+=f"<p><meter value='{r['regression_rate']}'></meter>{r['method']} {r['regression_rate']:.1%}</p>"
page+='<pre>'+html.escape(json.dumps(dict(environment=env,pressure=pressure),indent=2))+'</pre>'
page+=''.join(table(k,v) for k,v in tables.items())
class Check(HTMLParser):
    rows=0
    def handle_starttag(self,tag,attrs):
        assert tag not in ('script','iframe','img','link')
        self.rows+=tag=='tr'
file=out/'report.html'
file.write_text(page)
check=Check()
check.feed(file.read_text())
assert check.rows==sum(len(v)+1 for v in tables.values() if v)
for artifact in out.iterdir():
    content=artifact.read_text()
    assert all(token not in content for token in ('10.10.1.', 'admin.phc','/home/','/mnt/','password','payload','<script','192.0.2.'))
print(summary)
