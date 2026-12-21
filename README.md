# loon-parser

Loon 与 Quantumult X 相关脚本工具集。

## 文件

| 文件 | 用途 |
|---|---|
| `loon-node-prefix-parser.js` | 节点前缀解析器（Loon resource-parser），把 ss/vmess/vless/trojan/Mieru/Clash/Base64/QX 等格式转成 Loon 节点 |
| `qx-node-prefix-parser.js` | QX resource-parser，把 Trojan/Mieru URI、Loon 节点行及 QX 原生行规范为 QX 节点格式，并按 `$resource.tag` 加节点前缀 |
| `jq2js.js` | jq → JS 转换器，把 QX 的 `jsonjq-response-body` 表达式翻译成 Loon 可执行的 JS |

## QX resource parser

`qx-node-prefix-parser.js` follows the Quantumult X resource parser API (`$resource.content`, `$resource.tag`, `$done({content})`). It converts `trojan://` and `mieru(s)://` links and Loon Trojan/Mieru node lines into QX `trojan=` / `mieru=` entries; existing QX Trojan/Mieru entries are preserved with an idempotent `$resource.tag` prefix. Other input lines pass through unchanged.

Mieru UDP relay is emitted only when enabled by the input, using both `udp-relay=true` and `udp-over-tcp=true`. Explicit non-TCP Mieru URI entries are left unchanged. QX's official sample does not document `traffic-pattern`, so this parser does not emit that option.

Use as Quantumult X `resource_parser_url`:

```ini
resource_parser_url = https://raw.githubusercontent.com/zmjde/loon-parser/main/qx-node-prefix-parser.js
```

Regression test: `node test-qx-parser.js` (synthetic Trojan/Mieru nodes only).

## jq2js

Loon 不支持 QX 的 `jsonjq-response-body`，迁移插件时这部分规则会全部失效。`jq2js` 把它翻译成等效 JS。

```js
const { jqToJs } = require('./jq2js');
jqToJs('.data |= map(select(.keyName | test("config\\.(ad|search)") | not))');
// → d.data=(d.data||[]).filter(x=>!new RegExp("config\\.(ad|search)").test(x.keyName));
```

支持的语法：赋值、管道、`map(select())`、`test()`、`IN()`、`del()`、`and`/`or`。

命令行：

```bash
node jq2js.js '.data=[]'
```

测试：`node jq2js.test.js`（8/8 通过）
