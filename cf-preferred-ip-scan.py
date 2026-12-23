#!/usr/bin/env python3
"""Daily Cloudflare preferred-IP scan from your own broadband.
Run daily on your computer; send cf-scan-result.txt to Muse when results improve.
Stage 3 (2026-12-22): top 10 IPs are re-tested continuously for 5 minutes
(one TLS probe every 5s, 60 samples) and ranked by p95 latency + failure rate,
so a momentarily fast but unstable IP does not win.
"""
import concurrent.futures, ipaddress, random, socket, ssl, time, datetime
HOST="your-tunnel-host.example.com"
CIDRS=["173.245.48.0/20","103.21.244.0/22","103.22.200.0/22","103.31.4.0/22","141.101.64.0/18","108.162.192.0/18","190.93.240.0/20","188.114.96.0/20","197.234.240.0/22","198.41.128.0/17","162.158.0.0/15","104.16.0.0/13","104.24.0.0/14","172.64.0.0/13","131.0.72.0/22"]
def candidates(n=150):
    out=[]
    for c in CIDRS:
        hosts=list(ipaddress.ip_network(c).hosts())
        out += [str(x) for x in random.sample(hosts,min(n,len(hosts)))]
    random.shuffle(out); return out
def tcp(ip):
    s=time.time()
    try:
        with socket.create_connection((ip,443),timeout=2): return ip,(time.time()-s)*1000
    except Exception: return ip,None
def tls(item):
    ip,tcp_ms=item; ctx=ssl.create_default_context(); s=time.time()
    try:
        with socket.create_connection((ip,443),timeout=3) as sock:
            with ctx.wrap_socket(sock,server_hostname=HOST) as t:
                t.sendall(f"HEAD / HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n".encode())
                if t.recv(128): return ip,tcp_ms,(time.time()-s)*1000
    except Exception: pass
    return ip,tcp_ms,None
ips=candidates(); print("Scanning",len(ips),"IPs",datetime.datetime.now())
with concurrent.futures.ThreadPoolExecutor(100) as p:
    tcp_r=sorted([x for x in p.map(tcp,ips) if x[1] is not None],key=lambda x:x[1])
with concurrent.futures.ThreadPoolExecutor(40) as p:
    tls_r=sorted([x for x in p.map(tls,tcp_r[:100]) if x[2] is not None],key=lambda x:x[2])
# Stage 3: continuous 5-minute stability test on the top 10
def probe(ip):
    ctx=ssl.create_default_context(); s=time.time()
    try:
        with socket.create_connection((ip,443),timeout=3) as sock:
            with ctx.wrap_socket(sock,server_hostname=HOST) as t:
                t.sendall(f"HEAD / HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n".encode())
                if t.recv(128): return (time.time()-s)*1000
    except Exception: pass
    return None
top=[ip for ip,a,b in tls_r[:10]]
print(f"Stage 3: continuous 5-minute test on top {len(top)} IPs (probe every 5s)...")
samples={ip:[] for ip in top}; fails={ip:0 for ip in top}
start=time.time()
for i in range(60):
    with concurrent.futures.ThreadPoolExecutor(len(top) or 1) as p:
        for ip,r in zip(top,p.map(probe,top)):
            if r is None: fails[ip]+=1
            else: samples[ip].append(r)
    wait=start+(i+1)*5-time.time()
    if wait>0 and i<59: time.sleep(wait)
def stats(ip):
    v=sorted(samples[ip])
    if not v: return (99999,99999,99999,100.0)
    avg=sum(v)/len(v); p95=v[min(len(v)-1,int(len(v)*0.95))]; mx=v[-1]
    return (avg,p95,mx,fails[ip]/60*100)
ranked=sorted(top,key=lambda ip:(stats(ip)[3],stats(ip)[1]))
lines=[f"Cloudflare daily scan {datetime.datetime.now():%Y-%m-%d %H:%M}",f"Host: {HOST}","","Stage 3 continuous 5-min ranking (by fail rate, then p95):"]+[f"{ip} avg={stats(ip)[0]:.0f}ms p95={stats(ip)[1]:.0f}ms max={stats(ip)[2]:.0f}ms fail={stats(ip)[3]:.0f}%" for ip in ranked]+["","Stage 1/2 quick results:"]+[f"{ip} tcp={a:.0f}ms tls={b:.0f}ms" for ip,a,b in tls_r[:30]]
text="\n".join(lines); print(text); open("cf-scan-result.txt","w").write(text+"\n")
