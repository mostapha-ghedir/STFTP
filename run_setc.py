import os,subprocess,time,statistics,math,filecmp,json,random
import sys; R=os.path.abspath(sys.argv[1] if len(sys.argv)>1 else '.'); D='/tmp/bn'; os.makedirs(D+'/root',exist_ok=True); OUT=os.getcwd(); os.chdir(D)
open('root/f','wb').write(os.urandom(10*1024*1024)); os.chmod('root/f',0o644); os.chmod(D,0o755)
kid,psk=os.urandom(8).hex(),os.urandom(32).hex()
for n,s in (('s.keys',f'{kid} {psk} rw {D}/root 100000000\n'),('c.key',f'{kid} {psk}\n')):
    open(n,'w').write(s); os.chmod(n,0o600)
srv=[subprocess.Popen([R+'/tftpd/tftpd','--foreground','--user','root','--address',f'127.0.0.1:{p}']+k+(['--secure'] if not k else [])+[D+'/root'],stderr=subprocess.DEVNULL) for p,k in ((17001,[]),(17002,['--key-file',D+'/s.keys']))]
time.sleep(1)
def run(sec,b,w):
    a=[R+'/tftp/tftp','-m','binary']+(['--key-file',D+'/c.key'] if sec else [])+['-B',str(b),'-W',str(w),'127.0.0.1',str(17002 if sec else 17001),'-c','get','f','out']
    t=time.perf_counter(); subprocess.run(a,check=True,stdout=subprocess.DEVNULL); t=(time.perf_counter()-t)*1000
    assert os.path.getsize('out')==10*1024*1024; return t
res=[]
for b,w in ((512,1),(512,16),(1428,1),(1428,16),(8192,1),(8192,16)):
    v={0:[],1:[]}
    for i in range(32):
        for s in (0,1):
            x=run(s,b,w)
            if i>=2: v[s].append(x)
    r=[b,w]
    for s in (0,1): r+= [round(statistics.mean(v[s]),1), round(2.045*statistics.stdev(v[s])/math.sqrt(30),1)]
    r.append(round((r[4]/r[2]-1)*100)); res.append(r); print(r,flush=True)
json.dump(res,open(OUT+'/res.json','w'))
for p in srv: p.kill()
