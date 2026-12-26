import os,subprocess,time,sys
B=sys.argv[1]; D='/tmp/lg'; os.makedirs(D+'/root',exist_ok=True); os.chmod(D,0o755); os.chdir(D)
open('root/f','wb').write(os.urandom(3000)); os.chmod('root/f',0o644); open('up','wb').write(b'y'*100)
kid,psk=os.urandom(8).hex(),os.urandom(32).hex()
open('k','w').write(f'{kid} {psk} r {D}/root 100000\n'); open('c','w').write(f'{kid} {psk}\n'); os.chmod('k',0o600); os.chmod('c',0o600)
s=subprocess.Popen([B+'/tftpd/tftpd','--foreground','--user','root','--address','127.0.0.1:17201','--key-file',D+'/k',D+'/root'],stderr=subprocess.DEVNULL); time.sleep(.5)
for a in (['get','nofile','o'],['get','../x','o'],['put','up','new'],['get','f','o']):
    r=subprocess.run([B+'/tftp/tftp','-m','binary','--key-file','c','127.0.0.1','17201','-c']+a,capture_output=True,text=True,timeout=40)
    print(a, r.returncode, (r.stdout+r.stderr).strip()[:90])
s.kill()
