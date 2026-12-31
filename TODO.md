  ──────
  一、用户体验（高优先级）
  1. text 格式输出信息密度低、重点不突出
  现状（report.mbt:72-105）：

    127.0.0.1:38483 open target=127.0.0.1 elapsed_ms=0 service=http status=200 title=Welcome
    to My App findings=http.server,nginx.server
  问题：

  • target=127.0.0.1 与行首 IP 重复（扫描纯 IP 时 100% 冗余）
  • banner、server、location、证书摘要/校验结果在 text 模式下完全不可见，必须切到 jsonl
  • title=Welcome to My App 含空格却无引号，与后续字段边界模糊
  • elapsed_ms 放在靠前位置稀释了核心信息

  2. stderr 摘要过于简洁
  现状（cmd/mscan/main.mbt:202-204）：
    completed=2 open=1 closed=1 timed_out=0 failed=0

  缺少总耗时，零值计数占空间但无信息量。无开放端口时 stdout
  完全为空，用户容易误以为程序没执行。
  3. --help 参数平铺无分组

  cmd/mscan/options.mbt:197-238 中 30+ 选项全部平铺，常用的 -p/--probe/--scope
  和高级预算参数混杂，缺少使用示例。

  4. 错误提示缺乏引导
  扫描非回环目标报 target is outside scope: 192.168.1.1，但未提示用户 "默认仅允许回环，请使用
  --scope <file>"。同样 --checks/--rules requires an explicit --probe mode
  也没有给出具体可用的 mode 列表。

  5. --progress 默认关闭
  大范围扫描时终端长时间只显示 policy ... 一行。对交互用户来说，默认开启进度（如检测到 TTY
  时自动设 --progress 1000）体验更好。
  ──────
  二、CLI 健壮性（中优先级）
  6. 不支持 --flag=value 形式
  cmd/mscan/options.mbt:99-184 仅支持 --flag value（空格分隔）。--probe=http、-p80
  这类常见写法会报 unknown option。
  7. --version 仅在单独使用时生效

  cmd/mscan/main.mbt:21-24 要求 args.length() == 2 && args[1] == "--version"，混合使用 mscan 
  --version -p 80 时会进入正常解析流程而不是打印版本。

  8. 目标文件空行/注释处理可能的 edge case
  cmd/mscan/main.mbt:54-63 中 line.split("#").next().unwrap().trim()
  对只含注释的行能正确处理，但文件末尾没有换行时依赖 split("\n") 的行为，建议确认。
  ──────
  三、代码质量与可维护性（中优先级）

  9. 证书 SAN 解析过于宽泛
  certificate.mbt:41-49 对 OpenSSL 输出的每一行都按逗号匹配 DNS: / IP Address:，而不是仅在
  X509v3 Subject Alternative Name 段内匹配。如果 Subject/Issuer 中含有 DNS: 前缀的 OID
  值或组织名恰巧命中，会产生误匹配。

  10. HTTP 探测中 probe_connection 函数过长
  probe.mbt:58-227 是一个 170 行的 async 函数，嵌套 3 层 try/catch，TLS/plain
  两个分支各有大量重复的 read_http + http_info + 证书拼接逻辑。可以提取出 probe_http_stream
  和 attach_certificate_info 两个辅助函数来减少重复和嵌套深度。

  11. Options 中部分字段用 mut 而构造后从不修改

  cmd/mscan/options.mbt:2-34 中 Options 的所有字段都标记为 mut（除
  targets/files/exclude），但 parse_args 返回后这些字段再也不被修改。如果 MoonBit 支持
  builder 模式或初始化后冻结，可以考虑减少 mut。

  12. 魔法数字散落各处
  • 4096（目标文件条目上限）在 cmd/mscan/main.mbt:58
  • 1048576（1 MiB 文件上限）在 cmd/mscan/main.mbt:258 和 rules.mbt:25
  • 65536（证书大小上限）在 certificate.mbt:91 和 probe.mbt:95
  • 16384（HTTP header 上限）在 http.mbt:39 和 http.mbt:45

  这些限制值建议提为命名常量并集中管理。
  ──────
  四、功能补全（低优先级，属 roadmap 范围）
  13. IPv6 CIDR 展开未实现
  README 明确标注了 "IPv6 CIDR expansion is not
  implemented"，但没有在解析时报错——用户如果传入 ::1/64 不会得到 CIDR
  展开也不会得到错误提示。

  14. HTTP/2 和 TLS ALPN 未处理

  当前 HTTPS 探测固定发送 HTTP/1.0 请求（probe.mbt:82）。如果对端仅支持 HTTP/2
  且强制升级，会得到无法解析的响应。可以在 probe_error 中给出更清晰的 "server requires
  HTTP/2" 诊断。

  15. --nmap 只传发现的开放端口

  cmd/mscan/main.mbt:129 中 discovered 仅在 options.nmap is Some(_)
  时才收集开放端口到内存。设计上是正确的（避免无用内存），但当扫描全部超时时，Nmap
  不会被调用且没有任何提示，用户可能困惑。
  ──────
  五、测试覆盖（低优先级）

  16. --format csv 的端到端回归覆盖弱

  tests/cli_smoke.mbtx:72-74 只验证了 CSV 的 header 和包含 "127.0.0.1"
  字段，没有验证含特殊字符（逗号、引号、换行）的 service JSON 在 CSV 中的正确转义。

  17. 边界值测试可加强

  • --retries 10 --retry-delay 60000（上限组合）
  • --concurrency 1024 --rate 1000（上限组合）
  • 端口范围 1-65535 + --exclude-ports 1-65534（结果只剩 65535）
  • 4096 条目标文件上限的边界
  ──────
  建议优先级排序

   优先级      │ 编号        │ 改动                                   │ 收益
  ─────────────┼─────────────┼────────────────────────────────────────┼──────────────────────
   P0          │ 1, 2        │ 优化 text 输出格式和 stderr 摘要       │ 直接影响每次使用体验
   P1          │ 3, 4, 5     │ --help 分组、错误提示引导、默认进度    │ 降低上手门槛
   P1          │ 6           │ 支持 --flag=value                      │ CLI 习惯兼容
   P2          │ 9, 10, 12   │ SAN 解析收窄、probe 函数拆分、常量提取 │ 代码健壮性和可维护性
   P3          │ 13-17       │ 功能补全和测试覆盖                     │ 长期质量
  ──────
  已完成（用户体验 1-5）：
  1. text 输出：行首 endpoint+state，补全 service/banner/server/location/证书摘要与校验结果，
     title 等自由文本按需引号与转义，target 仅在不同于 address 时显示，elapsed_ms 移到末尾。
  2. stderr 摘要：保留 completed/open，省略为零的计数，追加总耗时 elapsed_ms；
     open=0 时提示 "no open ports found"（未用 --all 时附带提示）。
  3. --help 按 Targets / Scan control / Service discovery / Detection / Output /
     Safety and budgets / General 分组，并给出使用示例。
  4. 错误提示：scope 拒绝信息提示默认仅回环及 --scope FILE 的用法；
     --checks/--rules 错误信息列出可用的 --probe 模式。
  5. --progress 默认 1000ms，--progress 0 可关闭（当前 stdio API 无 TTY 检测）。
  另：为通过新版工具链的 --deny-warn，将 4 个仅含私有字段的公开类型改为抽象 struct（接口等价）。
