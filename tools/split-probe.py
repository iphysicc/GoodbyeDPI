"""Different ways to cut a real ClientHello, mixed at the same moment and rate, with a full
handshake each time. Runs next to the installed protection: no admin rights, no side effects.
Usage: python -I split-probe.py [seconds] [blocked,hosts] [normal,hosts] [kinds]
Kinds rec-N: first record holds N bytes, TCP cut after the second record's header (what the
engine sends); late-N: the same with the server name moved to the end of the hello.
"""
import sys,ssl,socket,time,random,collections,threading,struct
arg=lambda n,d: sys.argv[n] if len(sys.argv)>n else d
BLOCKED=arg(2,'discord.com,wattpad.com').split(','); NORMAL=arg(3,'www.isbank.com.tr,www.turkiye.gov.tr,www.cloudflare.com').split(',')
IPS={h:sorted({a[4][0] for a in socket.getaddrinfo(h,443,socket.AF_INET)}) for h in BLOCKED+NORMAL}
KINDS=arg(4,'whole,tcp-mid,rec-mid,rec+tcp-mid,tcp-3').split(',')
def sni_last(d):
    p=9+2+32; p+=1+d[p]; p+=2+struct.unpack('>H',d[p:p+2])[0]; p+=1+d[p]
    q=p+2; ex=[]
    while q<len(d):
        l=struct.unpack('>H',d[q+2:q+4])[0]; ex.append(d[q:q+4+l]); q+=4+l
    return d[:p+2]+b''.join(sorted(ex,key=lambda e:e[:2]==b'\0\0'))
def pieces(d,host,k):
    if k[4:].isdigit() or k[5:].isdigit():
        n=int(k.split('-')[1]); r=d[5+n:]
        return [d[:3]+struct.pack('>H',n)+d[5:5+n]+d[:3]+struct.pack('>H',len(r)),r]
    i=d.find(host.encode()); m=i+len(host)//2
    if k=='whole': return [d]
    if k=='tcp-mid': return [d[:m],d[m:]]
    if k=='tcp-3': return [d[:m-2],d[m-2:m+1],d[m+1:]]
    a,b=d[5:m],d[m:]                         # two TLS records
    r1=d[:3]+struct.pack('>H',len(a))+a; r2=d[:3]+struct.pack('>H',len(b))+b
    return [r1+r2] if k=='rec-mid' else [r1,r2]
def one(host,k):
    c=ssl.create_default_context(); c.set_alpn_protocols(['h2','http/1.1'])
    i,o=ssl.MemoryBIO(),ssl.MemoryBIO(); w=c.wrap_bio(i,o,server_hostname=host)
    try: w.do_handshake()
    except ssl.SSLWantReadError: pass
    d=o.read()
    if k.startswith('late'): d=sni_last(d)
    try:
        with socket.create_connection((random.choice(IPS[host]),443),4) as s:
            s.settimeout(5); s.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
            for p in pieces(d,host,k): s.sendall(p)
            while True:
                r=s.recv(16384)
                if not r: return 'closed'
                if k.startswith('late'): return 'ok' if r[:1]==b'\x16' else 'alert'
                i.write(r)
                try: w.do_handshake(); s.sendall(o.read()); return 'ok'
                except ssl.SSLWantReadError:
                    x=o.read()
                    if x: s.sendall(x)
    except ConnectionResetError: return 'RESET'
    except (TimeoutError,socket.timeout): return 'timeout'
    except ssl.SSLError as e: return 'ssl '+str(e.reason)
    except OSError as e: return 'os %s'%e.errno
T0=time.time(); R=[]; END=int(arg(1,50))
def work():
    while time.time()-T0<END:
        h=random.choice(BLOCKED) if random.random()<.8 else random.choice(NORMAL); k=random.choice(KINDS)
        t=time.time()-T0; R.append((t,h,k,one(h,k))); time.sleep(.25)
ts=[threading.Thread(target=work) for _ in range(8)]; [t.start() for t in ts]; [t.join() for t in ts]
for h in BLOCKED+NORMAL:
    print(h)
    for k in KINDS:
        c=collections.Counter(r for t,a,b,r in R if a==h and b==k); print('   %-12s ok %d/%d %s'%(k,c['ok'],sum(c.values()),{x:y for x,y in c.items() if x!='ok'} or ''))
print('per 5 s, whole vs others, blocked sites (ok/total):')
for s in range(0,END,5):
    f=lambda w:[r=='ok' for t,h,k,r in R if s<=t<s+5 and h in BLOCKED and (k=='whole')==w]
    a,b=f(True),f(False); print('  %2d s  %d/%d   %d/%d'%(s,sum(a),len(a),sum(b),len(b)))
