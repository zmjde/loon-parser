const fs=require('fs');
const vm=require('vm');
const src=fs.readFileSync(__dirname+'/qx-node-prefix-parser.js','utf8');
function run(content,tag='feed'){
 let out;
 vm.runInNewContext(src,{$resource:{content,tag},atob:s=>Buffer.from(s,'base64').toString('binary'),$done:x=>{out=x.content;}} ,{timeout:2000});
 return out;
}
function ok(x,m){if(!x)throw new Error(m);}
const input=[];
for(let i=1;i<=83;i++)input.push(`trojan://pw${i}@t${i}.example:443?sni=sni${i}.example#T-${i}`);
for(let i=1;i<=13;i++)input.push(`mierus://user${i}:pw${i}@m${i}.example?port=${10000+i}&protocol=TCP&profile=default&udp=true#M-${i}`);
const output=run(input.join('\n'));
const lines=output.split(/\r?\n/).filter(Boolean);
const trojan=lines.filter(x=>/^trojan=/i.test(x)).length;
const mieru=lines.filter(x=>/^mieru=/i.test(x)).length;
ok(trojan===83,`trojan count ${trojan}`);ok(mieru===13,`mieru count ${mieru}`);
ok(output.includes('trojan=t1.example:443, password=pw1, over-tls=true, tls-verification=true, tls-host=sni1.example, tag=feed-T-1'),'Trojan URI output');
ok(output.includes('mieru=m1.example:10001, username=user1, password=pw1, udp-relay=true, udp-over-tcp=true, tag=feed-M-1'),'Mieru URI output');
const native=run('trojan=qx.example:443, password="pw", over-tls=true, tag=Old\nmieru=mq.example:9000, username="u", password="p", udp-relay=true, udp-over-tcp=true, tag=Old-M');
ok(native.includes('tag=feed-Old')&&!native.includes('qx.example:443, qx.example:443'),'QX native Trojan prefix');
ok(native.includes('tag=feed-Old-M'),'QX native Mieru prefix');
const loon=run('A = Trojan, t.example, 443, "pw", transport=tcp, sni=t.example\nB = Mieru, m.example, 9000, "user", "pw", udp=true');
ok(loon.includes('trojan=t.example:443, password=pw, over-tls=true, tls-verification=true, tls-host=t.example, tag=feed-A'),'Loon Trojan input');
ok(loon.includes('mieru=m.example:9000, username=user, password=pw, udp-relay=true, udp-over-tcp=true, tag=feed-B'),'Loon Mieru input');
const b64=Buffer.from('trojan://p@x.example:443#X').toString('base64');
ok(run(b64).includes('trojan=x.example:443'),'Base64 input');
const nonTcp=run('mierus://u:p@m.example?port=443&protocol=UDP#U');
ok(nonTcp.includes('mierus://'),'non-TCP Mieru remains unchanged');
const extra=[
 'ss://YWVzLTI1Ni1nY206cHc=@ss.example:443#SS',
 'vmess://'+Buffer.from(JSON.stringify({add:'vm.example',port:443,id:'uuid',ps:'VM',net:'ws',path:'/ws',host:'cdn.example',tls:'tls'})).toString('base64'),
 'vless://uuid@vl.example:443?security=tls&type=ws&host=cdn.example&path=%2Fv#VL',
 'anytls://pw@an.example:443?sni=an.example#AN',
 'hysteria2://pw@hy.example:443?sni=hy.example&obfs=salamander&obfs-password=op#HY',
 'socks://dXNlcjpwYXNzQHNvY2tzLmV4YW1wbGU6MTA4MA==#SOCKS',
 'https://user:pass@http.example:443#HTTPS',
 'P = https, 192.0.2.1, 443, username=u, password=p, tls-host=example.test',
 'hy2://hpw@hyhop.example:8443-8445,9000?insecure=1&hop-interval=10s#HOP',
 'ss://'+Buffer.from('chacha20-ietf-poly1305:spass@fullss.example:8388').toString('base64')
].join('\n');
const more=run(extra);
for(const t of ['shadowsocks=ss.example:443','vmess=vm.example:443','vless=vl.example:443','anytls=an.example:443','hysteria2=hy.example:443','socks5=socks.example:1080','http=http.example:443','port-hopping=8443-8445,9000','method=chacha20-ietf-poly1305, password=spass']) ok(more.includes(t),'missing '+t);
const loonMore=run('S = Shadowsocks, ss.example, 443, aes-128-gcm, "pw"\nV = VLESS, vl.example, 443, "uuid", transport=tcp\nH = Hysteria2, hy.example, 443, "pw"');
ok(loonMore.includes('shadowsocks=ss.example:443')&&loonMore.includes('vless=vl.example:443')&&loonMore.includes('hysteria2=hy.example:443'),'extended Loon lines');
const hy2Defaults=run('hysteria2://pw@hy-default.example:443#HY');
ok(hy2Defaults.includes('block-quic=false')&&!hy2Defaults.includes('block-quic=true'),'QX Hysteria2 should default to block-quic=false');
const hy2Explicit=run('hy2://pw@hy-explicit.example:443?block-quic=true#HY');
ok(hy2Explicit.includes('block-quic=true')&&!hy2Explicit.includes('block-quic=false'),'explicit block-quic must be preserved');
const nativeHy2=run('hysteria2=hy-native.example:443, password=pw, tag=Native');
ok(nativeHy2.includes('block-quic=false'),'QX native Hysteria2 should default to block-quic=false');
const nativeHy2Explicit=run('hysteria2=hy-native.example:443, password=pw, block-quic=true, tag=Native');
ok(nativeHy2Explicit.includes('block-quic=true')&&!nativeHy2Explicit.includes('block-quic=false'),'QX explicit block-quic must be preserved');
const surge=run('S = ss, ss.example, 443, encrypt-method=aes-128-gcm, password=sp, udp-relay=true\nT = trojan, tr.example, 443, password=tp, sni=tr.example, skip-cert-verify=false\nH = http, h.example, 8080, username=u, password=p\nY = hysteria2, hy.example, 443, password=hp, udp-relay=true');
ok(surge.includes('shadowsocks=ss.example:443, method=aes-128-gcm, password=sp, udp-relay=true, tag=feed-S'),'Surge SS');
ok(surge.includes('trojan=tr.example:443, password=tp, over-tls=true, tls-verification=true, tls-host=tr.example, tag=feed-T'),'Surge Trojan');
ok(surge.includes('http=h.example:8080, username=u, password=p, tag=feed-H'),'Surge HTTP');
ok(surge.includes('hysteria2=hy.example:443, password=hp, udp-relay=true, block-quic=false, tag=feed-Y'),'Surge Hysteria2 default QUIC');
console.log(JSON.stringify({trojan,mieru,additionalUris:'pass',extendedLoon:'pass',surge:'pass',qxNative:'pass',loonInput:'pass',base64:'pass',nonTcp:'preserved',tagPrefix:'pass'}));
