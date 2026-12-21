# Loon node parser Mieru support

Updated: 2026-12-21

## Files

- `loon-node-prefix-parser.js`: local modified parser, based on upstream `zmjde/loon-parser` main as fetched on 2026-12-21.
- `loon-node-prefix-parser_upstream_20261221.js`: untouched upstream snapshot.
- `loon-node-prefix-parser_pre-mieru_20261221.js`: pre-change rollback copy.
- `test-parser.js`: regression test for the Loon parser with synthetic nodes only; no subscription URL/token or real credentials.
- `qx-node-prefix-parser.js`: Quantumult X resource parser for SS/SSR, VMess, VLESS, Trojan, Mieru, AnyTLS, Hysteria2, HTTP(S), SOCKS5 URIs; common Loon and Surge node lines, QX tag prefixing.
- `qx-node-prefix-parser_pre-merge_20261221.js`: exact pre-merge rollback copy.
- `test-qx-parser.js`: QX parser regression tests with synthetic nodes only.

## Changes

- Add direct `mieru://` and official `mierus://` import parsing into Loon's `name=mieru,server,port,"username","password",...` format.
- Preserve supported URI options: `udp`, `block-quic`, `ip-mode`, `server-dns`, and `traffic-pattern`.
- Require a numeric single port from 1 to 65535; an explicit non-TCP protocol is left unchanged because Loon Mieru uses TCP transport.
- Recognize/canonicalize existing native Loon Mieru lines, including upper-case `MIERU`, and prefix node names idempotently.
- Add Mieru conversion for Clash YAML and sing-box JSON forms.
- Trojan handling was already present; it is retained and regression-tested.

## QX parser

- Input support: QX native node lines plus `ss://`, `ssr://`, VMess JSON/Base64 URI, VLESS URI, Trojan/Trojan-Go URI, `mieru(s)://`, AnyTLS URI, Hysteria2/`hy2://`, HTTP(S), and SOCKS URI; direct conversion for common Loon lines.
- Outputs are QX node formats (`shadowsocks=`, `vmess=`, `vless=`, `trojan=`, `mieru=`, `anytls=`, `hysteria2=`, `http=`, `socks5=`). Existing node tags are prefixed idempotently using `$resource.tag`.
- Hysteria2 mapping includes SNI, TLS verification, UDP relay, port hopping/interval, Salamander password and download bandwidth. Unknown or unsupported transport input is passed through unchanged rather than silently rewritten.
- Mieru UDP relay emits both `udp-relay=true` and `udp-over-tcp=true` only when input explicitly enables UDP. Non-TCP Mieru share links are left unchanged. QX official sample does not document `traffic-pattern`; the QX parser does not invent one.
- The upstream parser also supports a much broader set (for example SSD, additional Shadowrocket/Quantumult URI variants, custom parameterization, rewrite/rule conversion and Clash YAML). This merge intentionally ports the common node protocols and common Loon/Surge rows only; it does **not** replicate the full 276 KB upstream script or its rule/rewrite features. The upstream file contains no Mieru converter; local Mieru support remains.
- Upstream license status could not be verified (GitHub license endpoint returned 404; source embeds licenses for bundled third-party components only). The additions here were reimplemented from behavior review rather than copied wholesale; attribution header preserved as parser is project-authored.
- Official QX `sample.conf` documents Trojan/Mieru QX line shapes; official `resource-parser.js` documents `$resource.content`, `$resource.tag` and `$done({content})`.

## Verification

Run from this folder:

```sh
node --check loon-node-prefix-parser.js
node --check qx-node-prefix-parser.js
node --check test-parser.js
node --check test-qx-parser.js
node test-parser.js
node test-qx-parser.js
```

QX tests use synthetic inputs: 83 Trojan URIs, 13 Mieru URIs, SS, VMess, VLESS, AnyTLS, Hysteria2, HTTP(S), SOCKS, common Loon rows and tested Surge SS/Trojan/HTTP rows, plus tag-prefix and non-TCP preservation cases. Clash YAML, SSD, and the upstream rewrite/rule-list tooling are not included in this merge.

The provided subscription endpoint returned HTTP 403 to this browser/runtime, so its live body was not inspected. Tests therefore verify the documented Loon/Mieru formats, not the actual 96-node feed. Nothing in this folder contains the subscription token.

The Loon parser update was published in `c233d846b4e91fda12fbfb70a57d100a70879ab9`. The new QX parser, its regression test, and the repository README update were published in `fc8ccbe37b7c9de2938a335b1a1050c149fcffd9`; remote commit verification passed.
