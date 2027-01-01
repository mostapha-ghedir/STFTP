import csv,json,statistics as st,collections
R='/tmp/claude-0/final/res/'
g=collections.defaultdict(list); bad=[]
for l in open(R+'emulated-delay.csv'):
    p=l.strip().split(',')
    if len(p)==8 and p[0].isdigit():
        g[(int(p[3]),int(p[4]),p[2],p[1])].append(float(p[5]))
        if p[6]!='0' or p[7]!='PASS': bad.append(l)
print('emu n',sum(map(len,g.values())),'bad',bad)
d=[]
for b,w in ((512,1),(512,16),(512,64),(1428,1),(1428,16)):
    r=[]
    for op in ('get','put'):
        for m in ('plain','secure'):
            v=g[(b,w,op,m)]; q=st.quantiles(v,n=4); r.append(st.median(v)); 
            if (q[2]-q[0])/st.median(v)>0.02: print('IQR>2%',b,w,op,m,(q[2]-q[0])/st.median(v))
        d.append((r[-1]/r[-2]-1)*100)
    print(b,w,r)
print('diff',min(d),max(d))
c=list(csv.DictReader(open(R+'impairment.csv'))); k=collections.defaultdict(list)
for x in c: k[(x['impairment'],x['mode'])].append(x)
for kk,v in sorted(k.items()): print(kk,len(v),sum(x['rc']=='0' and x['match']=='1' for x in v),round(st.median(float(x['ms']) for x in v)))
print([x for x in c if x['rc']!='0' or x['match']!='1'])
