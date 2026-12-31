import re,sys,collections
tot=collections.Counter()
for l in open('o/map'):
    m=re.match(r'\s*[0-9a-f]+\s+[0-9a-f]+\s+([0-9a-f]+)\s+\d+\s+o/(\S+)\.o:\((\.[a-z]+)',l)
    if m: 
        sec=m.group(3); tot[(m.group(2),'text+rodata' if sec in('.text','.rodata') else sec)]+=int(m.group(1),16)
lib=('stftp','stftp-noise','monocypher','blake2s-ref')
for k,v in sorted(tot.items()): print(k,v)
for s in ('text+rodata','.data','.bss'): print('LIBRARY',s,sum(v for (o,c),v in tot.items() if o in lib and c==s))
