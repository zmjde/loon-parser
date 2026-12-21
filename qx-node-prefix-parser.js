/*
 * Quantumult X subscription resource parser: TROJAN + Mieru node normalization.
 * Source formats: QX server lines, Loon node lines, trojan://, mieru(s)://, Base64.
 * Quantumult X API: $resource.content / $resource.tag and $done({content}).
 * Updated 2026-12-21.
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
  function quote(s) { s = String(s == null ? '' : s); return /[\s,"]/g.test(s) ? JSON.stringify(s) : s; }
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
    if (at < 0) return null;
    var auth = dec(authority.slice(0, at)), hostpart = authority.slice(at + 1), user = '', pass = '';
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
    return null;
  }
  function parseLoon(raw) {
    var eq = raw.indexOf('=');
    if (eq < 1) return null;
    var name = raw.slice(0, eq).trim(), parts = splitCsv(raw.slice(eq + 1));
    var type = (parts.shift() || '').toLowerCase();
    if (type !== 'trojan' && type !== 'mieru') return null;
    var server = parts.shift(), port = parts.shift();
    if (!server || !port) return null;
    var p = kvMap(parts), out = [];
    if (type === 'trojan') {
      var password = parts.length ? unq(parts[0]) : '';
      var passthrough = p.password || password;
      out = ['password=' + quote(passthrough), 'over-tls=true'];
      out.push('tls-verification=' + (bool(p['skip-cert-verify']) ? 'false' : 'true'));
      if (p.sni) out.push('tls-host=' + p.sni);
      if (p.transport === 'ws') { out.push('obfs=wss'); if (p.host) out.push('obfs-host=' + p.host); if (p.path) out.push('obfs-uri=' + p.path); }
    } else {
      var u = unq(parts[0] || ''), pw = unq(parts[1] || '');
      out = ['username=' + quote(u), 'password=' + quote(pw)];
      if (bool(p.udp)) out.push('udp-relay=true', 'udp-over-tcp=true');
      if (p['skip-cert-verify']) out.push('tls-verification=' + (bool(p['skip-cert-verify']) ? 'false' : 'true'));
      if (p.sni) out.push('tls-host=' + p.sni);
    }
    return line(type, server + ':' + port, out, name);
  }
  function parseQxLine(raw) {
    var m = raw.match(/^\s*([a-z][a-z0-9_-]*)\s*=\s*(.*)$/i);
    if (!m || !/^(trojan|mieru)$/i.test(m[1])) return null;
    var fields = splitCsv(m[2]);
    var endpoint = fields.shift() || '';
    if (!endpoint) return null;
    var tag = '';
    fields.forEach(function (p) { var x = p.match(/^tag\s*=\s*(.*)$/i); if (x) tag = unq(x[1]); });
    if (!tag) { var addr = hp(endpoint); tag = addr[0] + (addr[1] ? '-' + addr[1] : ''); }
    if (!prefix || safeTag(tag).indexOf(prefix + '-') === 0 || safeTag(tag) === prefix) return raw;
    fields = fields.filter(function (p) { return !/^tag\s*=/i.test(p); });
    return m[1].toLowerCase() + '=' + endpoint + (fields.length ? ', ' + fields.join(', ') : '') + ', tag=' + withPrefix(tag);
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
    if (decoded && /(?:trojan|mierus?|mieru)=|(?:trojan|mierus?):\/\//i.test(decoded)) text = decoded;
    return text.split(/\r?\n/).map(function (raw) {
      var t = raw.trim();
      if (!t || /^[#;]/.test(t)) return raw;
      if (/^(?:trojan|mierus?):\/\//i.test(t)) { try { return parseUri(t) || raw; } catch (e) { return raw; } }
      var qx = parseQxLine(raw);
      if (qx) return qx;
      try { return parseLoon(raw) || raw; } catch (e) { return raw; }
    }).join('\n');
  }
  var output = input;
  try { output = transform(input); } catch (e) { output = input; }
  try { if (typeof $done === 'function') $done({ content: output }); } catch (e) {}
})();
