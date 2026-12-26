import os,socket,time,subprocess,base64,struct,multiprocessing as mp,sys
B=sys.argv[1]; D='/tmp/fl'; os.makedirs(D+'/root',exist_ok=True); os.chmod(D,0o755); os.chdir(D)
open('root/f','wb').write(os.urandom(1<<20)); os.chmod('root/f',0o644)
kid,psk=os.urandom(8),os.urandom(32)
open('k','w').write(f'{kid.hex()} {psk.hex()} r {D}/root 10000000\n'); open('c','w').write(f'{kid.hex()} {psk.hex()}\n'); os.chmod('k',0o600); os.chmod('c',0o600)
s=subprocess.Popen([B+'/tftpd/tftpd','--foreground','--user','root','--address','127.0.0.1:17301','--key-file',D+'/k',D+'/root'],stderr=subprocess.DEVNULL); time.sleep(.5)
def cpu(): f=open(f'/proc/{s.pid}/stat').read().split(') ')[1].split(); return (int(f[11])+int(f[12]))/os.sysconf('SC_CLK_TCK')
def forged():
    v=base64.urlsafe_b64encode(b'\1'+kid+os.urandom(63)).rstrip(b'=')
    return b'\0\1\0octet\0stftp\0'+v+b'\0'
def flood(rate,dur,c):
    so=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); r=forged(); t0=time.time(); n=0
    while time.time()-t0<dur:
        so.sendto(r,('127.0.0.1',17301)); n+=1
        if rate and n/rate>time.time()-t0: time.sleep(n/rate-(time.time()-t0))
    c.value=n
for rate in (0.001,1000,10000,0):
    c=mp.Value('l',0)
    p=None
    if rate!=0.001: p=mp.Process(target=flood,args=(rate,12,c)); p.start(); time.sleep(.5)
    c0=cpu(); t0=time.time(); ok=0; ts=[]
    for i in range(10):
        t=time.time()
        try: r=subprocess.run([B+'/tftp/tftp','-m','binary','--key-file','c','127.0.0.1','17301','-c','get','f','o'],capture_output=True,timeout=8); good=r.returncode==0
        except subprocess.TimeoutExpired: good=False
        if good: ok+=1; ts.append(time.time()-t)
        if time.time()-t0>10: break
    if p: p.join()
    print(f'rate={"none" if rate==0.001 else rate or "max"} sent_per_s={c.value//12} legit={ok}/{i+1} median_ms={sorted(ts)[len(ts)//2]*1000 if ts else -1:.0f} server_cpu_s={cpu()-c0:.2f} window_s={time.time()-t0:.1f}',flush=True)
s.kill()
