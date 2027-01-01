import os,sys,socket,time,subprocess,base64,struct,select
sys.path.insert(0,os.path.dirname(os.path.dirname(os.path.abspath(__file__)))); 
from stftp_core import Handshake
tftpd=sys.argv[1]; D='/tmp/pr'; os.makedirs(D+'/root',exist_ok=True); os.chmod(D,0o755)
open(D+'/root/f','wb').write(os.urandom(4096)); os.chmod(D+'/root/f',0o644)
kid,psk=os.urandom(8),os.urandom(32)
open(D+'/k','w').write(f'{kid.hex()} {psk.hex()} r {D}/root 100000\n'); os.chmod(D+'/k',0o600)
open(D+'/pub','wb').write(b'x'*4096); os.chmod(D+'/pub',0o644)
def server(port,sec):
    p=subprocess.Popen([tftpd,'--foreground','--user','root','--address',f'127.0.0.1:{port}']+(['--key-file',D+'/k'] if sec else ['--secure'])+[D+'/root'],stderr=subprocess.DEVNULL); time.sleep(.5); return p
def secreq(name,op=1):
    m=Handshake(psk,op,kid).write_msg1(name+b'\0octet\0')
    return struct.pack('!H',op)+b'\0octet\0noisetftp\0'+base64.urlsafe_b64encode(b'\1'+kid+m).rstrip(b'=')+b'\0'
def probe(req,port,dur=40):
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.sendto(req,('127.0.0.1',port)); t0=time.time(); got=[]
    while time.time()-t0<dur:
        if select.select([s],[],[],0.5)[0]:
            d=s.recv(65535); op=struct.unpack('!H',d[:2])[0]; got.append((round(time.time()-t0),{3:'DATA',5:'ERR',6:'OACK'}.get(op,op),len(d),struct.unpack('!H',d[2:4])[0] if op==5 else ''))
    return got
from concurrent.futures import ThreadPoolExecutor
a=server(17101,True); b=server(17102,False)
cases={'sec existing':(secreq(b'f'),17101),'sec missing':(secreq(b'nofile'),17101),'sec denied':(secreq(b'../x'),17101),'plain existing':(b'\0\1f\0octet\0',17102)}
with ThreadPoolExecutor(4) as ex:
    res={k:ex.submit(probe,*v) for k,v in cases.items()}
for k,v in res.items():
    g=v.result(); tot=sum(x[2] for x in g); n=len(cases[k][0])
    print(f'{k:15s} req={n}B replies={len(g)} bytes={tot} factor={tot/n:.2f}  {[(x[0],x[1],x[2],x[3]) for x in g]}')
a.kill(); b.kill()
