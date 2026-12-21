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
console.log(JSON.stringify({trojan,mieru,qxNative:'pass',loonInput:'pass',base64:'pass',nonTcp:'preserved',tagPrefix:'pass'}));
