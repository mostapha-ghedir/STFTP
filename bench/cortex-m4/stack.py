import re,subprocess,glob
fr={}
for f in glob.glob('o/*.su'):
    for l in open(f):
        a=l.split('\t'); fr[a[0].rsplit(':',1)[1]]=(int(a[1]),a[2].strip())
g={}; cur=None; ind=set()
for l in subprocess.run(['llvm-objdump','-d','--no-show-raw-insn','o/client.elf'],capture_output=True,text=True).stdout.splitlines():
    m=re.match(r'[0-9a-f]+ <(.+)>:',l)
    if m: cur=m.group(1); g[cur]=set(); continue
    m=re.search(r'\t(bl|b|b\.w)\s+0x[0-9a-f]+ <([^>+]+)>',l)
    if cur and m and m.group(2)!=cur: g[cur].add(m.group(2))
    if cur and re.search(r'\tblx\s+r',l): ind.add(cur)
memo={}
def depth(f,seen=()):
    if f in seen: return (0,())
    if f not in memo:
        best=max((depth(c,seen+(f,)) for c in g.get(f,())),default=(0,()))
        memo[f]=(fr.get(f,(0,))[0]+best[0],(f,)+best[1])
    return memo[f]
print(depth('_start'))
for f in ('stftp_client_request','stftp_client_finish','stftp_sealed_record','stftp_deliver'): print(f,depth(f))
print('indirect calls:',ind,'dynamic frames:',[k for k in g if fr.get(k,(0,'static'))[1]!='static'])
