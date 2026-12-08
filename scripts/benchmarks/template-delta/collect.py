"""Collect same-offset dirty/base page pairs from owned SWE-bench Firecracker VMs."""
import argparse, bisect, collections, concurrent.futures, hashlib, heapq, http.client, json, mmap, os
import random, re, socket, struct, subprocess, sys, threading, time
from pathlib import Path
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--study-dir', type=Path, required=True,
                    help='study root with the trace, template, client and storage directories')
parser.add_argument('--output', type=Path, required=True,
                    help='new private directory for events and paired pages')
parser.add_argument('--api-unit', required=True,
                    help='systemd service unit that owns the study Firecracker processes')
parser.add_argument('--api-url', default='http://127.0.0.1:18880',
                    help='sandbox API endpoint inside the study network namespace')
args = parser.parse_args()
import requests
P = args.study_dir.resolve()
D = args.output.resolve()
T = P/'bench/artifacts/swe-bench/traces'
MAN = json.loads((P/'proof/rc-template-records.json').read_text())
MAP = json.loads((T/'image-map.json').read_text())
K = 150000
N = 4096
ZERO = bytes(N)
MASK = (1 << 50)-1
ROW = struct.Struct('<QHHIB7x')
HEAD = struct.Struct('<QHHI')
LOCK = threading.Lock()
HEAP = []
EVENTS = []
OWN = set()
BASES = {}
STEPS = {1,4,8,12,20,32}
START = time.monotonic()
def log(name, **kw):
    with LOCK:
        with (D/'events.jsonl').open('a') as f: print(json.dumps(dict(event=name, elapsed=round(time.monotonic()-START,3),**kw)),file=f)
def api(method,path='',body=None):
    session=requests.Session();session.trust_env=False
    try:
        r=session.request(method,args.api_url.rstrip('/')+'/sandboxes'+path,json=body,headers={'X-API-Key':(P/'local.key').read_text().strip()},timeout=120)
        if not r.ok:raise RuntimeError('sandbox API '+str(r.status_code)+' '+path)
        return r.json() if r.content else {}
    finally:session.close()
class Unix(http.client.HTTPConnection):
    def __init__(self,pid):super().__init__('localhost',timeout=5);self.path='/proc/%d/cwd/firecracker.socket'%pid
    def connect(self):
        self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);self.sock.settimeout(6);self.sock.connect(self.path)
def fc(pid,method,path,body=None):
    s=Unix(pid)
    try:
        s.request(method,path,body=json.dumps(body) if body is not None else None,headers={'Content-Type':'application/json'})
        r=s.getresponse();b=r.read()
        if r.status>=300:raise RuntimeError('FC '+path+' '+str(r.status)+' '+str(b[:150]))
        return json.loads(b) if b else {}
    finally:s.close()
def contains(o,sid):return any(contains(v,sid) for v in o.values()) if isinstance(o,dict) else (any(contains(v,sid) for v in o) if isinstance(o,list) else o==sid)
def match(sid):
    assert sid in OWN
    for _ in range(16):
        for pid in subprocess.run(['pgrep','-x','firecracker'],capture_output=True,text=True).stdout.split():
            try:
                cgroups=Path('/proc/'+pid+'/cgroup').read_text().splitlines()
                if not any(args.api_unit in row.split(':',2)[-1].split('/') for row in cgroups):continue
                if contains(fc(int(pid),'GET','/mmds'),sid):return int(pid)
            except (OSError,ValueError,http.client.HTTPException):pass
        time.sleep(.10)
    raise RuntimeError('no Firecracker MMDS for owned sandbox')
class Base:
    def __init__(self,alias):
        ds=MAN[alias]['layers']['memory'];assert len(ds)==1
        self.digest=ds[0]
        self.file=(P/'h/snapshot-store/repository/managed-layers'/(ds[0].replace(':','_')+'.overlaybd.commit')).open('rb')
        self.data=mmap.mmap(self.file.fileno(),0,access=mmap.ACCESS_READ)
        f=self.data[-4096:];assert f[:24].hex()=='4c534d5400010200657e63d29444084ca2d2c8ec4fcfae8a'
        _,flags,ioff,ct,self.size=struct.unpack_from('<IIQQQ',f,24);assert flags==6 and self.size==1<<32
        self.ext=[]
        for a,b in struct.iter_unpack('<QQ',self.data[ioff:ioff+ct*16]):
            n=a>>50;l=(a&MASK)*512
            if n==0:continue
            off=(b&((1<<55)-1))*512;zero=(b>>55)&1
            assert l+n*512<=self.size and (zero or off+n*512<=ioff)
            assert not self.ext or self.ext[-1][1]<=l
            self.ext.append((l,l+n*512,off,zero))
        self.starts=[t[0] for t in self.ext]
    def get(self,pg):
        start=pg*N;end=start+N;i=max(0,bisect.bisect_right(self.starts,start)-1);data=None
        while i<len(self.ext):
            a,b,off,z=self.ext[i];i+=1
            if a>=end:break
            lo=max(start,a);hi=min(end,b)
            if z or hi<=lo:continue
            if lo==start and hi==end:
                data=self.data[off+lo-a:off+hi-a];break
            if data is None:data=bytearray(N)
            data[lo-start:hi-start]=self.data[off+lo-a:off+hi-a]
        if data is None:return 0,ZERO
        data=bytes(data);return (1 if data==ZERO else 2),data
    def verify(self,pid,seed):
        lines=Path('/proc/%d/maps'%pid).read_text().splitlines()
        devs={l.split()[-1] for l in lines if 'rw-p' in l and re.search(r'/dev/ublkb[0-9]+$',l)}
        assert len(devs)==1,devs
        f=os.open(devs.pop(),os.O_RDONLY)
        try:
            rng=random.Random(seed);pgs={rng.randrange(self.size//N) for _ in range(100)}
            for a,b,_,_ in self.ext:
                for q in (a//N-1,a//N,(b-1)//N,b//N):
                    if 0<=q<self.size//N:pgs.add(q)
            for pg in pgs:
                assert os.pread(f,N,pg*N)==self.get(pg)[1],('base comparison failed',self.digest,pg)
            return len(pgs)
        finally:os.close(f)
def capture(slot,step,pid,sid):
    assert sid in OWN and contains(fc(pid,'GET','/mmds'),sid)
    fc(pid,'PATCH','/vm',{'state':'Paused'})
    try:
        rr=fc(pid,'GET','/vm/dirty-memory-ranges');assert rr['page_size']==N and rr['memory_size']==1<<32
        rr=sorted(rr['ranges'],key=lambda r:r['image_offset']);last=0;count=0;cand=[]
        rng=random.Random(202612080000+slot*100+step)
        with LOCK:
            for r in rr:
                a,h,n=r['image_offset'],r['base_host_virt_addr'],r['length'];assert a>=last and (a|h|n)%N==0 and a+n<=1<<32
                last=a+n;count+=n//N
                for d in range(0,n,N):
                    u=rng.getrandbits(64)
                    if len(HEAP)<K:heapq.heappush(HEAP,-u)
                    elif u < -HEAP[0]:heapq.heapreplace(HEAP,-u)
                    else:continue
                    cand.append((u,(a+d)//N,h+d))
            lim=-HEAP[0] if len(HEAP)==K else (1<<64)-1
        fd=os.open('/proc/%d/mem'%pid,os.O_RDONLY)
        try:
            out=D/('s%02d-c%02d.dirty'%(slot,step))
            with out.open('xb') as f:
                for u,pg,h in cand:
                    if u>lim:continue
                    b=os.pread(fd,N,h);assert len(b)==N
                    f.write(HEAD.pack(u,slot,step,pg));f.write(b)
        finally:os.close(fd)
    finally:fc(pid,'PATCH','/vm',{'state':'Resumed'})
    with LOCK:EVENTS.append((slot,step,count,out))
    log('bitmap',slot=slot,step=step,dirty=count)
def run(item):
    slot,(name,alias)=item;base=Base(alias);BASES[slot]=base
    tr=json.loads((T/'replays'/name).read_text())['trajectory'];sid=api('POST',body={'templateID':alias,'timeout':1800})['sandboxID']
    OWN.add(sid);log('create',slot=slot,sid=sid,alias=alias,trace=name,digest=base.digest)
    try:
        n=base.verify(match(sid),slot);log('base_verified',slot=slot,pages=n)
        # The first real command sees the freshly restored template, matching exec -> pause -> connect.
        for step,record in enumerate(tr[:32],1):
            if step>1:api('POST','/'+sid+'/connect',{'timeout':1800})
            cmd=record['action']
            ans=subprocess.run([str(P/'tip-bin/aenv'),'exec',sid,'bash','-lc',cmd],env=dict(os.environ,XDG_CONFIG_HOME=str(P/'client-config')),stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=180)
            log('exec',slot=slot,step=step,exit=ans.returncode,command_sha256=hashlib.sha256(cmd.encode()).hexdigest())
            if step in STEPS:capture(slot,step,match(sid),sid)
            api('POST','/'+sid+'/pause',{'memory':True})
    finally:
        api('DELETE','/'+sid);log('deleted',slot=slot,sid=sid)
def main():
    os.umask(0o077)
    D.mkdir(mode=0o700,exist_ok=False)
    aliases=sorted(MAP.items());random.Random(20261208).shuffle(aliases);chosen=aliases[:20]
    (D/'selection.json').write_text(json.dumps(chosen,indent=2))
    errors=[]
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
        fut={ex.submit(run,it):it for it in enumerate(chosen)}
        for done in concurrent.futures.as_completed(fut):
            try:done.result()
            except Exception as e:
                import traceback
                errors.append((fut[done][0],repr(e)));print(traceback.format_exc(),flush=True)
    if errors:raise RuntimeError(errors)
    assert len(HEAP)==K and len({e[0] for e in EVENTS})>=10
    lim=-HEAP[0];n=0;dist=collections.Counter();h=hashlib.sha256()
    with (D/'corpus.bin').open('xb') as out:
        for sl,st,den,src in sorted(EVENTS):
            with src.open('rb') as f:
                while True:
                    row=f.read(HEAD.size+N)
                    if not row:break
                    assert len(row)==HEAD.size+N
                    u,s,t,pg=HEAD.unpack_from(row);assert (s,t)==(sl,st)
                    if u>lim:continue
                    flag,base=BASES[s].get(pg);r=ROW.pack(u,s,t,pg,flag)+row[HEAD.size:]+base;out.write(r);h.update(r);n+=1;dist[s]+=1
    assert n==K and len(dist)==len(chosen)
    report=dict(rows=n,sha256=h.hexdigest(),population=sum(x[2] for x in EVENTS),sample_by_slot=dict(dist),events=len(EVENTS),seed=20261208,steps=sorted(STEPS),elapsed=time.monotonic()-START,errors=errors)
    (D/'source.json').write_text(json.dumps(report,indent=2));print(json.dumps(report),flush=True)
if __name__=='__main__':main()
