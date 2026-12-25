/*
 * Quantumult X resource parser: common proxy subscription formats -> QX nodes.
 * Handles SS/SSR, VMess, VLESS, Trojan, Mieru, AnyTLS, Hysteria2, HTTP(S), SOCKS5 URIs;
 * plus common Loon node lines, QX tag prefixing and Base64-wrapped text.
 * Quantumult X API: $resource.content / $resource.tag and $done({content}).
 * Updated 2026-12-21: expanded common subscription formats after reviewing the cited upstream parser; Mieru stays supported.
 */
(function () {
  'use strict';
  var resource = typeof $resource === 'object' && $resource ? $resource : {};
  var input = typeof resource.content === 'string' ? resource.content : (typeof $resource === 'string' ? $resource : '');
  var prefix = safeTag(resource.tag || '');

  function dec(s) { try { return decodeURIComponent(String(s || '')); } catch (e) { return String(s || ''); } }
  function unq(s) {
    s = String(s == null ? '' : s).trim();
    if (s.length > 1 && ((s[0] === '"' && s[s.length - 1] === '"') || (s[0] === "'" && s[s.length - 1] === "'"))) s = s.slice(1, -1);
    return s.replace(/\\([\\"])/g, '$1');
  }
  function quote(s) { s = String(s == null ? '' : s); return /[\s,"]/.test(s) ? JSON.stringify(s) : s; }
  function safeTag(s) { return String(s || '').trim().replace(/[\r\n,]/g, '-').replace(/\s+/g, '-'); }
  function withPrefix(name) {
    name = safeTag(name || 'node');
    if (!prefix || name.indexOf(prefix + '-') === 0 || name === prefix) return name;
    return prefix + '-' + name;
  }
  function splitCsv(s) {
    var out = [], buf = '', q = '', esc = false;
    for (var i = 0; i < s.length; i++) {
      var c = s.charAt(i);
      if (esc) { buf += c; esc = false; continue; }
      if (c === '\\' && q) { buf += c; esc = true; continue; }
      if ((c === '"' || c === "'") && (!q || q === c)) { q = q ? '' : c; buf += c; continue; }
      if (c === ',' && !q) { out.push(buf.trim()); buf = ''; } else buf += c;
    }
    if (buf.trim()) out.push(buf.trim());
    return out;
  }
  function kvMap(parts) {
    var o = {};
    parts.forEach(function (p) {
      var i = p.indexOf('=');
      if (i > 0) o[p.slice(0, i).trim().toLowerCase()] = unq(p.slice(i + 1));
    });
    return o;
  }
  function queryMap(q) {
    var o = {};
    String(q || '').split('&').forEach(function (p) {
      var i = p.indexOf('=');
      if (i > 0) o[dec(p.slice(0, i)).toLowerCase()] = dec(p.slice(i + 1));
    });
    return o;
  }
  function hp(s) {
    s = String(s || '').trim();
    var m = s.match(/^\[([^\]]+)\]:(\d+)$/);
    if (m) return [m[1], m[2]];
    var i = s.lastIndexOf(':');
    if (i < 1) return [s, ''];
    return [s.slice(0, i), s.slice(i + 1)];
  }
  function bool(s) { return /^(true|1|yes)$/i.test(String(s || '')); }
  function line(type, endpoint, params, tag) {
    var fields = [type + '=' + endpoint].concat(params || []);
    fields.push('tag=' + withPrefix(tag));
    return fields.join(', ');
  }
  function parseUri(raw) {
    var s = raw.trim(), i = s.indexOf('://');
    if (i < 1) return null;
    var scheme = s.slice(0, i).toLowerCase(), rest = s.slice(i + 3), name = '';
    var h = rest.indexOf('#');
    if (h >= 0) { name = dec(rest.slice(h + 1)); rest = rest.slice(0, h); }
    var qi = rest.indexOf('?'), authority = qi < 0 ? rest : rest.slice(0, qi), q = queryMap(qi < 0 ? '' : rest.slice(qi + 1));
    var at = authority.lastIndexOf('@');
    if (at < 0 && scheme !== 'vmess' && scheme !== 'ss' && scheme !== 'socks') return null;
    var auth = at < 0 ? '' : dec(authority.slice(0, at)), hostpart = at < 0 ? authority : authority.slice(at + 1), user = '', pass = '';
    var colon = auth.indexOf(':');
    if (colon >= 0) { user = auth.slice(0, colon); pass = auth.slice(colon + 1); } else pass = auth;
    var a = hp(hostpart), server = a[0], port = a[1];
    if (scheme === 'mieru' || scheme === 'mierus') {
      port = q.port || port;
      if (!server || !/^\d{1,5}$/.test(port) || Number(port) < 1 || Number(port) > 65535) return null;
      if (q.protocol && q.protocol.toUpperCase() !== 'TCP') return null;
      var mp = ['username=' + quote(user), 'password=' + quote(pass)];
      if (q['udp-relay'] != null || q.udp != null) {
        var udp = bool(q['udp-relay'] || q.udp);
        mp.push('udp-relay=' + udp);
        if (udp) mp.push('udp-over-tcp=' + (q['udp-over-tcp'] == null ? 'true' : String(bool(q['udp-over-tcp']))));
      }
      if (q['fast-open'] != null) mp.push('fast-open=' + String(bool(q['fast-open'])));
      return line('mieru', server + ':' + port, mp, name || server + '-' + port);
    }
    if (scheme === 'trojan' || scheme === 'trojan-go') {
      if (!server || !port || !pass) return null;
      var tp = ['password=' + quote(pass), 'over-tls=true'];
      tp.push('tls-verification=' + ((bool(q.insecure) || q.allowinsecure === '1') ? 'false' : 'true'));
      var sni = q.sni || q.peer || '';
      if (sni) tp.push('tls-host=' + sni);
      var net = q.type || q.net || '';
      if (net.toLowerCase() === 'ws' || net.toLowerCase() === 'websocket') {
        tp.push('obfs=wss');
        if (q.host) tp.push('obfs-host=' + q.host);
        if (q.path) tp.push('obfs-uri=' + q.path);
      }
      return line('trojan', server + ':' + port, tp, name || server + '-' + port);
    }
    if (scheme === 'ss') {
      var credRaw = at < 0 ? authority : authority.slice(0, at), decoded = decode64(credRaw), methodPass = decoded && decoded.indexOf(':') >= 0 ? decoded : dec(credRaw);
      if(at<0&&decoded&&decoded.indexOf('@')>=0){var fullAt=decoded.lastIndexOf('@'),ssA=hp(decoded.slice(fullAt+1));server=ssA[0];port=ssA[1];methodPass=decoded.slice(0,fullAt);}
      var csep = methodPass.indexOf(':'); if (csep < 1 || !server || !port) return null;
      var ssMethod = methodPass.slice(0,csep), ssPass = methodPass.slice(csep+1), ssP=['method='+ssMethod,'password='+quote(ssPass),'udp-relay=false','fast-open=false'];
      var plugin=decodeURIComponent(q.plugin||''); if (/obfs/i.test(plugin)) { var po=parseQuery(plugin.replace(/^[^;]*;?/,'').replace(/;/g,'&'));if(po.mode)ssP.push('obfs='+po.mode);if(po.host)ssP.push('obfs-host='+po.host); }
      return line('shadowsocks',server+':'+port,ssP,name||server+'-'+port);
    }
    if (scheme === 'ssr') {
      var ssr=decode64(rest.split('?')[0]); if(!ssr)return null; var sp=ssr.split(':');if(sp.length<6)return null;
      server=sp[0];port=sp[1];var ssrP=['method='+sp[3],'password='+quote(decode64(sp.slice(5).join(':'))||sp.slice(5).join(':')),'udp-relay=false','fast-open=false'];
      if(sp[2]&&sp[2]!=='origin')ssrP.push('ssr-protocol='+sp[2]);if(sp[4]&&sp[4]!=='plain')ssrP.push('obfs='+sp[4]);
      var ssrQ=parseQuery(queryTail(rest));if(ssrQ.obfsparam)ssrP.push('obfs-host='+quote(decode64(ssrQ.obfsparam)||ssrQ.obfsparam));if(ssrQ.protoparam)ssrP.push('ssr-protocol-param='+quote(decode64(ssrQ.protoparam)||ssrQ.protoparam));
      return line('shadowsocks',server+':'+port,ssrP,name||server+'-'+port);
    }
    if (scheme === 'vmess') {
      var vtext=decode64(rest);if(!vtext)return null;var v;try{v=JSON.parse(vtext.split(String.fromCharCode(0))[0]);}catch(e){return null;}
      server=String(v.add||'');port=String(v.port||'');if(!server||!/^\d{1,5}$/.test(port))return null;var vp=['method='+String(v.scy||v.security||'auto'),'password='+quote(v.id||''),'aead='+(String(v.aid||'0')==='0'?'true':'false'),'udp-relay=false','fast-open=false'];
      var vn=String(v.net||'tcp').toLowerCase();if(vn==='ws'){vp.push('obfs='+(v.tls?'wss':'ws'),'obfs-uri='+(v.path||'/'));if(v.host)vp.push('obfs-host='+v.host);}else if(vn==='http'){vp.push('obfs=http');if(v.path)vp.push('obfs-uri='+v.path);if(v.host)vp.push('obfs-host='+v.host);}else if(v.tls==='tls'||v.tls===true)vp.push('obfs=over-tls');else if(vn!=='tcp'&&vn!=='none')return null;
      if(v.sni)vp.push('tls-host='+v.sni);return line('vmess',server+':'+port,vp,name||dec(v.ps||'')||server+'-'+port);
    }
    if (scheme === 'vless') {
      if(!server||!port||!auth)return null;var vl=['method=none','password='+quote(auth),'udp-relay=false','fast-open=false'];var net=(q.type||q.net||'tcp').toLowerCase(),sec=q.security||q.encryption||'';
      if(net==='ws'||net==='websocket'){vl.push('obfs='+(sec==='tls'?'wss':'ws'));if(q.path)vl.push('obfs-uri='+q.path);if(q.host)vl.push('obfs-host='+q.host);}else if(net==='http'){vl.push('obfs=http');if(q.path)vl.push('obfs-uri='+q.path);if(q.host)vl.push('obfs-host='+q.host);}else if(net!=='tcp'&&net!=='none')return null;
      if(sec==='tls'||q.tls==='1'){if(net==='tcp')vl.push('obfs=over-tls');}if(q.sni||q.peer)vl.push('tls-host='+(q.sni||q.peer));if(q.flow)vl.push('vless-flow='+q.flow);if(q.pbk)vl.push('reality-base64-pubkey='+q.pbk);if(q.sid)vl.push('reality-hex-shortid='+q.sid);
      return line('vless',server+':'+port,vl,name||server+'-'+port);
    }
    if (scheme === 'anytls') {
      if(!server||!port||!pass)return null;var ap=['password='+quote(pass),'over-tls=true','udp-relay=true'];if(q.sni||q.peer)ap.push('tls-host='+(q.sni||q.peer));if(q.insecure==='1'||q.allowinsecure==='1')ap.push('tls-verification=false');
      return line('anytls',server+':'+port,ap,name||server+'-'+port);
    }
    if (scheme === 'hysteria2' || scheme === 'hy2') {
      if(!server)return null;port=port||'443';var hp2=['password='+quote(pass),'udp-relay=true','tls-verification='+(q.insecure==='1'||q.allowinsecure==='1'?'false':'true')];if(q.sni||q.peer)hp2.push('tls-host='+(q.sni||q.peer));
      var ports=q['port-hopping']||q.mport||(/[, -]/.test(port)?port:'');if(ports){hp2.push('port-hopping='+ports);port=String(ports).split(/[,-]/)[0];}if(q['hop-interval']||q['port-hopping-interval'])hp2.push('port-hopping-interval='+(q['hop-interval']||q['port-hopping-interval']));if(q['obfs-password'])hp2.push('obfs=salamander','obfs-password='+quote(q['obfs-password']));if(q.down||q['download-bandwidth'])hp2.push('download-bandwidth='+String(q.down||q['download-bandwidth']).replace(/\\s*mbps$/i,''));if(q['block-quic']!=null)hp2.push('block-quic='+String(bool(q['block-quic'])));else hp2.push('block-quic=false');
      return line('hysteria2',server+':'+port,hp2,name||server+'-'+port);
    }
    if (scheme === 'http' || scheme === 'https') {
      if(!server||!port)return null;var httpP=[];if(user)httpP.push('username='+quote(user));if(pass)httpP.push('password='+quote(pass));if(scheme==='https'||q.tls==='1')httpP.push('over-tls=true');if(q.sni||q.peer)httpP.push('tls-host='+(q.sni||q.peer));
      return line('http',server+':'+port,httpP,name||server+'-'+port);
    }
    if (scheme === 'socks' || scheme === 'socks5') {
      if(at<0){var sd=decode64(authority);if(!sd)return null;var si=sd.lastIndexOf('@');if(si<0)return null;var su=sd.slice(0,si),sh=sd.slice(si+1),sc=su.indexOf(':');user=sc<0?'':su.slice(0,sc);pass=sc<0?su:su.slice(sc+1);a=hp(sh);server=a[0];port=a[1];}
      if(!server||!port)return null;var socksP=[];if(user)socksP.push('username='+quote(user));if(pass)socksP.push('password='+quote(pass));return line('socks5',server+':'+port,socksP,name||server+'-'+port);
    }
    return null;
  }
  function parseLoon(raw) {
    var eq = raw.indexOf('=');
    if (eq < 1) return null;
    var name = raw.slice(0, eq).trim(), parts = splitCsv(raw.slice(eq + 1));
    var type = (parts.shift() || '').toLowerCase();
    if (!/^(trojan|mieru|shadowsocks|shadowsocksr|vmess|vless|anytls|hysteria2|http|https|socks5)$/i.test(type)) return null;
    var server = parts.shift(), port = parts.shift();
    if (!server || !port) return null;
    var p = kvMap(parts), out = [];
    var originalType = type;
    var positional = parts.filter(function (part) { return part.indexOf('=') < 0; }).map(unq);
    if (type === 'trojan') {
      var password = positional[0] || p.password || '';
      out = ['password=' + quote(password), 'over-tls=true'];
      out.push('tls-verification=' + (bool(p['skip-cert-verify']) ? 'false' : 'true'));
      if (p.sni) out.push('tls-host=' + p.sni);
      if (p.transport === 'ws') { out.push('obfs=wss'); if (p.host) out.push('obfs-host=' + p.host); if (p.path) out.push('obfs-uri=' + p.path); }
    } else if (type === 'mieru') {
      var u = positional[0] || p.username || '', pw = positional[1] || p.password || '';
      out = ['username=' + quote(u), 'password=' + quote(pw)];
      if (bool(p.udp)) out.push('udp-relay=true', 'udp-over-tcp=true');
      if (p['skip-cert-verify']) out.push('tls-verification=' + (bool(p['skip-cert-verify']) ? 'false' : 'true'));
      if (p.sni) out.push('tls-host=' + p.sni);
    } else if (type === 'shadowsocks' || type === 'shadowsocksr') {
      var cipher=positional[0]||p.method||'', secret=positional[1]||p.password||'';
      if(!cipher||!secret)return null;
      type='shadowsocks';out=['method='+cipher,'password='+quote(secret),'udp-relay='+String(bool(p.udp)||bool(p['udp-relay']))];
      if(p['fast-open']!=null)out.push('fast-open='+String(bool(p['fast-open'])));
      if(p.obfs)out.push('obfs='+p.obfs);if(p['obfs-name'])out.push('obfs='+p['obfs-name']);if(p['obfs-host'])out.push('obfs-host='+p['obfs-host']);
      if(originalType==='shadowsocksr'&&p.protocol)out.push('ssr-protocol='+p.protocol);if(originalType==='shadowsocksr'&&p['protocol-param'])out.push('ssr-protocol-param='+quote(p['protocol-param']));
    } else if (type === 'vmess') {
      var uuid=positional[1]||p.password||'';if(positional.length>2&&/^(auto|none|aes)/i.test(positional[0]))uuid=positional[1];else if(p.uuid)uuid=p.uuid;
      if(!uuid)return null;out=['method='+ (p.method||positional[0]||'auto'),'password='+quote(uuid),'udp-relay=false'];if(p.alterId||p.aid)out.push('aead='+(String(p.alterId||p.aid)==='0'?'true':'false'));
      var trans=p.transport||'tcp';if(trans==='ws'||trans==='wss'){out.push('obfs='+(trans==='wss'||bool(p['over-tls'])?'wss':'ws'));if(p.path)out.push('obfs-uri='+p.path);if(p.host)out.push('obfs-host='+p.host);}else if(trans==='http'||trans==='h2'){out.push('obfs=http');if(p.path)out.push('obfs-uri='+p.path);if(p.host)out.push('obfs-host='+p.host);}else if(bool(p['over-tls']))out.push('obfs=over-tls');else if(trans!=='tcp')return null;
      if(p.sni)out.push('tls-host='+p.sni);
    } else if (type === 'vless') {
      var vid=positional[0]||p.uuid||p.password;if(!vid)return null;out=['method=none','password='+quote(vid),'udp-relay=false'];var vt=p.transport||'tcp';
      if(vt==='ws'||vt==='wss'){out.push('obfs='+(vt==='wss'||bool(p['over-tls'])?'wss':'ws'));if(p.path)out.push('obfs-uri='+p.path);if(p.host)out.push('obfs-host='+p.host);}else if(vt==='http'||vt==='h2'){out.push('obfs=http');if(p.path)out.push('obfs-uri='+p.path);if(p.host)out.push('obfs-host='+p.host);}else if(vt!=='tcp')return null;
      if(p.sni)out.push('tls-host='+p.sni);if(p.flow)out.push('vless-flow='+p.flow);if(p['public-key'])out.push('reality-base64-pubkey='+p['public-key']);if(p['short-id'])out.push('reality-hex-shortid='+p['short-id']);
    } else if (type === 'anytls') {
      var anypass=positional[0]||p.password||'';if(!anypass)return null;out=['password='+quote(anypass),'over-tls=true','udp-relay=true'];if(p.sni)out.push('tls-host='+p.sni);
    } else if (type === 'hysteria2') {
      var hypass=positional[0]||p.password||'';out=['password='+quote(hypass),'udp-relay=true'];if(p.sni)out.push('tls-host='+p.sni);if(p['skip-cert-verify'])out.push('tls-verification='+ (bool(p['skip-cert-verify'])?'false':'true'));if(p.obfs&&p['obfs-password'])out.push('obfs=salamander','obfs-password='+quote(p['obfs-password']));if(p['port-hopping'])out.push('port-hopping='+p['port-hopping']);
    } else {
      type='http';if(positional[0])out.push('username='+quote(positional[0]));if(positional[1])out.push('password='+quote(positional[1]));if(type==='https'||bool(p['over-tls']))out.push('over-tls=true');if(p.sni)out.push('tls-host='+p.sni);
    }
    return line(type, server + ':' + port, out, name);
  }
  function parseSurgeLine(raw) {
    var eq=raw.indexOf('=');if(eq<1)return null;
    var tag=raw.slice(0,eq).trim(), parts=splitCsv(raw.slice(eq+1)), rawKind=(parts.shift()||'').trim(), kind=rawKind.toLowerCase(), originalKind=kind;
    if(rawKind!==kind || !/^(ss|shadowsocks|vmess|trojan|vless|http|https|socks5|anytls|hysteria2|hy2)$/.test(kind))return null;
    var endpoint=(parts.shift()||'').trim(), a=hp(endpoint), server=a[0], port=a[1];
    if(!server)return null;
    if(!port && parts.length && /^\d{1,5}$/.test(parts[0].trim()))port=parts.shift().trim();
    if(!port)return null;
    var p=kvMap(parts), out=[], type=kind;
    if(kind==='ss'||kind==='shadowsocks'){type='shadowsocks';if(!p['encrypt-method']&&!p.method)return null;out=['method='+(p['encrypt-method']||p.method),'password='+quote(p.password||''),'udp-relay='+String(bool(p['udp-relay']))];if(p.obfs)out.push('obfs='+p.obfs);if(p['obfs-host'])out.push('obfs-host='+p['obfs-host']);}
    else if(kind==='vmess'){out=['method='+(p.method||'auto'),'password='+quote(p.password||''),'udp-relay='+String(bool(p['udp-relay']))];if(p.obfs)out.push('obfs='+p.obfs);if(p['obfs-host'])out.push('obfs-host='+p['obfs-host']);if(p['obfs-uri'])out.push('obfs-uri='+p['obfs-uri']);if(p['tls-host'])out.push('tls-host='+p['tls-host']);}
    else if(kind==='trojan'){out=['password='+quote(p.password||''),'over-tls=true','tls-verification='+String(!bool(p['skip-cert-verify']))];if(p.sni||p['tls-host'])out.push('tls-host='+(p.sni||p['tls-host']));if(p.obfs==='wss'||p.obfs==='ws'){out.push('obfs='+p.obfs);if(p['obfs-host'])out.push('obfs-host='+p['obfs-host']);if(p['obfs-uri'])out.push('obfs-uri='+p['obfs-uri']);}}
    else if(kind==='vless'){out=['method=none','password='+quote(p.password||''),'udp-relay='+String(bool(p['udp-relay']))];if(p.obfs)out.push('obfs='+p.obfs);if(p['obfs-host'])out.push('obfs-host='+p['obfs-host']);if(p['obfs-uri'])out.push('obfs-uri='+p['obfs-uri']);if(p.sni)out.push('tls-host='+p.sni);}
    else if(kind==='anytls'){type='anytls';out=['password='+quote(p.password||''),'over-tls=true','udp-relay='+String(bool(p['udp-relay']))];if(p.sni)out.push('tls-host='+p.sni);}
    else if(kind==='hy2'||kind==='hysteria2'){type='hysteria2';out=['password='+quote(p.password||''),'udp-relay='+String(bool(p['udp-relay'])),'block-quic='+(p['block-quic']!=null?String(bool(p['block-quic'])):'false')];if(p.sni)out.push('tls-host='+p.sni);if(p['skip-cert-verify'])out.push('skip-cert-verify='+String(bool(p['skip-cert-verify'])));}
    else {type='http';if(p.username)out.push('username='+quote(p.username));if(p.password)out.push('password='+quote(p.password));if(originalKind==='https'||bool(p['over-tls']))out.push('over-tls=true');if(p.sni)out.push('tls-host='+p.sni);}
    return line(type,server+':'+port,out,tag);
  }
  function parseQxLine(raw) {
    var m = raw.match(/^\s*([a-z][a-z0-9_-]*)\s*=\s*(.*)$/i);
    if (!m || !/^(trojan|mieru|shadowsocks|http|socks5|vless|vmess|anytls|hysteria2)$/i.test(m[1])) return null;
    var fields = splitCsv(m[2]);
    var endpoint = fields.shift() || '';
    if (!endpoint) return null;
    var tag = '';
    fields.forEach(function (p) { var x = p.match(/^tag\s*=\s*(.*)$/i); if (x) tag = unq(x[1]); });
    if (!tag) { var addr = hp(endpoint); tag = addr[0] + (addr[1] ? '-' + addr[1] : ''); }
    var changed = false;
    if (m[1].toLowerCase() === 'hysteria2' && !fields.some(function (p) { return /^block-quic\s*=/i.test(p); })) {
      fields.push('block-quic=false'); changed = true;
    }
    if (prefix && safeTag(tag).indexOf(prefix + '-') !== 0 && safeTag(tag) !== prefix) {
      fields = fields.filter(function (p) { return !/^tag\s*=/i.test(p); });
      tag = withPrefix(tag);
      changed = true;
    }
    return changed ? m[1].toLowerCase() + '=' + endpoint + (fields.length ? ', ' + fields.join(', ') : '') + ', tag=' + tag : raw;
  }
  function decode64(s) {
    try {
      var b = String(s).replace(/\s/g, '').replace(/-/g, '+').replace(/_/g, '/');
      if (!/^[A-Za-z0-9+/]*={0,2}$/.test(b) || b.length < 12) return '';
      while (b.length % 4) b += '=';
      var x = atob(b), bytes = '';
      for (var i = 0; i < x.length; i++) bytes += '%' + ('0' + x.charCodeAt(i).toString(16)).slice(-2);
      return decodeURIComponent(bytes);
    } catch (e) { return ''; }
  }
  function transform(text) {
    text = String(text || '').replace(/^\uFEFF/, '');
    var decoded = decode64(text);
    if (decoded && /(?:trojan|mierus?|mieru|shadowsocks|ssr|vmess|vless|anytls|hysteria2|http|socks5)=|(?:trojan|mierus?|ss|ssr|vmess|vless|anytls|hysteria2|hy2|http|https|socks5):\/\//i.test(decoded)) text = decoded;
    return text.split(/\r?\n/).map(function (raw) {
      var t = raw.trim();
      if (!t || /^[#;]/.test(t)) return raw;
      if (/^(?:trojan|mierus?|ss|ssr|vmess|vless|anytls|hysteria2|hy2|http|https|socks|socks5):\/\//i.test(t)) { try { return parseUri(t) || raw; } catch (e) { return raw; } }
      var qx = parseQxLine(raw);
      if (qx) return qx;
      try { var surge=parseSurgeLine(raw); if(surge)return surge; } catch (e) {}
      try { return parseLoon(raw) || raw; } catch (e) { return raw; }
    }).join('\n');
  }
  var output = input;
  try { output = transform(input); } catch (e) { output = input; }
  try { if (typeof $done === 'function') $done({ content: output }); } catch (e) {}
})();
