# 变更日志

按版本倒序。根因分析与日志样例见 [`docs/pitfalls.md`](docs/pitfalls.md)，
「慢在哪一层」的判据见 [`docs/kb-index.md`](docs/kb-index.md)。

---

## 0.2.64

- **CI 接入固定签名 keystore 与 Psiphon `client.config`**：
  - GitHub Actions 通过 Repository Secrets（`ANDROID_KEYSTORE_B64`、`ANDROID_KEYSTORE_PASSWORD`、`ANDROID_KEY_ALIAS`、`ANDROID_KEY_PASSWORD`）固定 debug APK 签名，后续版本可直接 `adb install -r` 覆盖升级无需卸载；
  - GitHub Actions 通过 `PSIPHON_CLIENT_CONFIG_B64` 在构建时注入脱敏后的 Android 版 `assets/psiphon/client.config`，修复 Psiphon 出口提示缺少配置文件无法启动的问题。

## 0.2.63

- **修复 OpenVPN 出口每次第 1 次 establish 必报 `IllegalArgumentException: Cannot set address`**：
  - 根因：`MTU=1160` 低于 RFC 8200 / Linux 内核要求 IPv6 的最小链路 MTU `1280`，导致 `establishOpenVpnTun()` 第 1 次尝试强行加 `fd00:1::1/128` 必然被 `Vpn.jniSetAddresses` 拒绝（真机 7/7 复现），回退到「不带 v6」的第 2 次才成功；
  - 修复：`establishOpenVpnTun()` 与 `establishTun()` 仅在 `MTU >= 1280` 时尝试挂载 IPv6 地址，并对 `establish` 失败日志截断多行远程堆栈为单行摘要。
- **首页日志卡片新增「清空」按钮**：在首页 `LogCard` 右上角 `复制 / 分享` 旁直接提供「清空」，无需再深入 `设置 → 诊断 → 清空日志`（两处共用同一清空方法并同步清理冻结快照）。
- **大幅简化手机版日志并修复正常退出误报崩溃**：
  - 将 `[app] 正常退出` 移到 `engine.disconnect()` 与 `closeTun()` 之后，防止 `CrashGuard` 误判并递归嵌套「上次进程没有正常结束」；
  - 精简重复与底层调试噪音（重复 `系统 VPN 已启用`、`tun fd`、`socket protector`、预注册/账号就绪、`session` 常规状态流转、候选端点枚举、握手中间态、`[守护]` 暂态波动与 `Disconnect` 从 `error` 态收尾报错）。

## 0.2.62

- **彻底根治「Xehn 频繁卡死 / ANR 无响应」死锁与主线程阻塞问题**：
  - **死锁根因（Go 层 + JNI 重入）**：`warpBackend.freshOpenVPNIDs()` 持有 `b.mu.Lock()` 期间调用 `report(...)` 输出日志（“跳过 N 个最近失败过的节点”或“全部 N 个候选都在 10m0s 内失败过，清空失败记忆后重试”），经 `LogSink.OnLog` 同步回调 Kotlin `EngineBridge.refresh(e)` 再跨 JNI 调回 Go `Engine.StatusJSON()` → `wb.SocksAddr()` → 再次请求同一把 `b.mu.Lock()`，导致整个调用链自死锁；随后 `HomeScreen` UI 主线程每秒轮询 `statusJSON()` 全部堵死在 `b.mu` 上，引发 5 秒 ANR 甚至被系统 `iAwareF` 强杀；
  - **Engine 锁与生命周期修复**：`freshOpenVPNIDs()` 与 `preferEndpoint()`、`SocksAddr()` 不再持有 `b.mu` 跨越日志回调/磁盘读写或 `Session` 调用；`Session.Close()` / `SocksAddr()` / `Counters()` 加轻量 `stateMu` 防并发撕裂；`Engine.startStats()` 绑定可取消 `ctx` 并传播至 `ProbeLatency` / `ProbeSystemThroughput`，避免旧会话 `stopStats()` 后仍延迟向下一轮连接写入 `[守护]` 超时与 `needRecover`；
  - **异步解耦与全主线程净化**：`EngineBridge.onLog` 取消同步反调 `statusJSON()`（改为无阻塞合并信号异步刷新），`ArrayDeque` 环形缓冲 + 单线程落盘协程消除主线程写盘与 O(N²) 日志列表拷贝；`WarpVpnService.scope` 从 `Dispatchers.Main.immediate` 彻底迁至 `Dispatchers.IO`，所有 `disconnect()`、`establishTun()`、`teardownAfterFailure()`、`shutdown()`、`startWatchdog()` 全部离主线程串行受控执行，并对 `tunPfd` 加锁保护；`HomeScreen` / `SettingsScreen` / `LanShareScreen` 的轮询、`vpnGateNodes` 与网卡枚举均迁入 `Dispatchers.IO`。

## 0.2.61

- **彻底修复 OpenVPN / Psiphon 已连通但首页按钮下方仍显示「未连接」的状态机竞态 Bug**：
  - 根因：`establishOpenVpnTun()` / `establishTun()` 建新 TUN 前会调用 `closeTun()` 回收旧 fd，而旧版 `closeTun()` 无条件调用了 `e.markSubExitStopped()`，直接把正在 `StateConnecting` 的 OpenVPN/Psiphon 会话强行置回 `idle`，导致随后真正连通时引擎报错 `session: 状态 idle 不能转到 connected`，出现“系统 VPN 已挂、底层已通、首页却显示未连接 00:00:00”的假断开；
  - 双重修复：`WarpVpnService.closeTun(resetSubExitState = false)` 默认仅关闭旧 fd，仅在 `shutdown()`、`teardownAfterFailure()` 与订阅出口异常收尾时传 `true`；同时 Go 引擎 `Engine.MarkSubExitStopped()` 仅在 `subExitActive == true` 时回收状态机，绝不误伤普通/OpenVPN/Psiphon 连接会话。

## 0.2.60

- **彻底修复 Android 12 及以下（API < 33）「绕过大陆」模式建 TUN 失败（Binder 1 MB 上限 `TransactionTooLargeException`）**：
  - 实测华为 HarmonyOS 4.2（Android 12 / API 31）下，`cn-cidrs.txt`（~8000 条）取完整补集后产生 `14,643` 条路由，`VpnService.Builder.establish()` 序列化 Binder Parcel 达 `1.23 MB`，超过 Android Binder `1 MB` 硬上限导致所有建链全部失败；
  - 新增 `RouteCompactor`：对大陆网段合并重叠/相邻区间后按 IP 覆盖量优先保留大块并二分收敛，将 `API < 33` 补集路由稳定控制在 `<= 4,000` 条（Parcel 约 `336 KB`），同时为 `API >= 33` 的 `excludeRoute` 增加 `<= 6,000` 条保护，保留 95%+ 大陆 IP 直连且绝不误放任何海外 IP；
  - 在 `establishOpenVpnTun` 与 `establishTun` 增加 `TransactionTooLargeException` 检测与自动降级为全局路由（`0.0.0.0/0`）即时重试兜底。

## 0.2.59

- **同步桌面版低会话僵尸节点降权与 MASQUE 握手窗口适配**：
  - Go 引擎（`VPNGateQualityScore`）与 Kotlin 排序（`VpnGateNode.qualityScore`）统一引入 15 人等效分母下限，并对 0 人（`1/8`）及 1–4 人极低会话节点（`1/4`）降权，避免实测失活的 1–2 人僵尸节点长期霸占候选前排；
  - `OpenUnderlay` 记录实际建链成功的底座协议，`OpenVPNHandshakeWindow` 按底座自适应设置握手与拨号超时（`WG/AWG` 14–18s，`MASQUE/MASQUE-H2` 20–24s），避免切到 `MASQUE-H2` 跨海链路时握手提前被掐断。

## 0.2.58

- **对齐桌面版底层抗阻断与节点稳定性加固**：
  - `dialWGTunnel` 默认优先尝试 `500/1701/4500`，当主端口“假握手、不过数据面”时自动轮换 `AWG` 混淆参数并补测 `extendedWarpPorts` 冷门备用端口；
  - `OpenUnderlay` 新增跨协议自动兜底（如 `AWG` 被运营商阻断时自动切 `MASQUE` / `MASQUE-H2` 建立第一跳底座），并在建系统 VPN 前预备好 `masque.json` 凭据；
  - VPN Gate 节点池支持 2 小时跨切片合并保底，严格将当前实时在线（`!Stale`）与 `TCP` 节点排在最前，并引入在线人数单用户带宽质量评分；
  - 收敛单节点 OpenVPN 握手超时至 14s（超时不再同节点重复空等），新增 45s 连接快放行阈值；
  - 升级后台守护：识别单向 TCP 重传假流量，新增半死卡顿（高延迟 + 连续 2 次吞吐低于 30 KB/s）自动拉黑当前节点并无缝切换到下一个健康节点，守护日志实时输出到界面。

## 0.2.41

- **新增第三种出口「订阅出口」**（内嵌 mihomo 内核）：`系统 tun → mihomo → 订阅节点 →
  本地 SOCKS 桥 → WARP`，与 OpenVPN 出口同构；前面选 WG/AWG/MASQUE 都成立
  （wwarp / masque-x2 嵌套场景不支持）。
- 内置按国家分片的免费订阅（`Au1rxx/free-vpn-subscriptions` 的 `by-country/clash-<CC>.yaml`，
  每小时更新），另加自定义订阅输入框；设置页只选国家，不展示节点列表。
- 为控制体积改打 **arm64 + `-ldflags=-w -s`**：APK 87.6 MB（mihomo 让 so 涨到 71 MB）。
- 待办：同国多节点测速选最快、失效自动切换（当前取订阅第一个）。

## 0.2.40

- **不再把「内层选点失败」和「用户主动取消」算进账号失败**：wwarp 外层已就绪、只有内层
  20 个端点没握上，也会触发「连续 2 次失败 → 重置本地 WARP 账号」，让用户以为要重新注册。
- MASQUE 连接后若落到美西/美东边缘（`colo=LAX/SJC/...`），日志直接提示「跨太平洋，
  下行只有几十兆，可换 AWG/WG 或重连换边缘」，避免把物理距离当成代码退化。

## 0.2.39

- **消除「慢节点被误判为测速失败」**：4 流口径要求每条流 5 秒内完成「穿透节点建连 + TLS」，
  慢节点只立得起 1–2 条就会被判死。新增单流兜底（1 流 + 8 秒建连 + 1 秒预热 + 2 秒采样），
  有数据就按实测速率报数，不再标红。
- 首字节超时文案改为带具体秒数（原「1 秒内没有收到首字节」有误导）。

## 0.2.38

- **修复 masque / masque-h2 / masque-x2 反复 `establish 异常: Cannot set address`**：
  WARP/MASQUE/Psiphon 共用的 `establishTun` 之前只有一组固定地址（`172.16.0.2` + `fd00::1`），
  上一个 tun 接口没回收时必然撞车；现在按「带 v6 → 不带 v6 → 不带 v6 且等 400ms」三档重试。
  （0.2.37 只覆盖了 OpenVPN 出口那条路径。）

## 0.2.37

- **关闭 gVisor 接收缓冲自适应，改固定大窗口（会话 8 MiB / 测速栈 4 MiB）**。
  `ModerateRecvBuf` 是「本轮拷得比上轮多才涨窗口」的正反馈，高 RTT 长连接被钉在几十 KB。
  实测固定韩国节点下行从「几兆」提升到 **≈80 Mbps**，赛风出口同步提升。
- 诊断升级为单流/四流两档：`[diag] WARP 上游 1 流 ≈ A，4 流 ≈ B`。

## 0.2.36

- netstack `WriteNotify` 改为**一次通知排空队列**，待发队列 64 → 256。
- 首次连 OpenVPN 出口时量一次「WARP 上游自身吞吐」，用于区分「上游限速」与「传输层慢」。

## 0.2.35

- 建 tun 地址改为**四组候选**依次尝试：`192.0.2.111 + v6` → 不带 v6 → 换地址 → 换网段。
  真机证实 `fd00::1` 会被上一个未回收的接口占住，导致 `Cannot set address`。
- 刷新节点对话框恢复进度说明（实时显示最近一条 `[vpngate]` 日志）。

## 0.2.34

- 撤销「刷新节点失败就重置 WARP 账号」，避免每次启动都重新注册设备。
- 错误包装改回 `%w`：建 tun 失败不再被当成账号失效（这是「反复注册」的真正根因）。

## 0.2.33

- **tun 地址替换（一对一 NAT）**：tun 用 `192.0.2.111`，包泵里换成节点下发的地址，
  绕开系统对 `10.211.x.x` 的拒绝。
- 刷新节点支持协议回退：`awg → wg → masque → masque-h2(TCP/443)`。

## 0.2.32

- 测速从「总字节 ÷ 时长」改为**每 250ms 采样、丢掉前两段、取中位数**，
  消除接收缓冲排空造成的假高速（曾出现 17 MB/s 的虚数）。
- tun 地址加前缀阶梯（后被 0.2.35 的四组候选取代）。

## 0.2.31

- **本地代理 / 局域网共享**在 VPN 模式下修好（`stack() != nil` 误判、出口分支清空地址、
  界面拿不到真实监听地址）。
- 新增 **DNS 防泄漏**：剔除国内公共解析器、解析器加 /32 主机路由、IPv6 fail-closed。

## 0.2.30

- 测速口径对齐 speedtest：**4 条并发流 + 800ms 预热 + 2s 稳态窗口**。
- 节点行重排：成功显示 `≈x MB/s · xxxms`，失败分「握手失败 / 测速失败」。
- OpenVPN 下行三处修复：接收窗口自适应、TCP_NODELAY、每包 64KB 分配。
- 赛风地区测速改为**每地区独立 controller + 4 路并发**，27 个地区约 1 分钟测完。

## 0.2.21 – 0.2.29（赛风地区测速阶段）

| 版本 | 内容 |
|---|---|
| 0.2.29 | 地区测速 110 秒硬预算、每国 8s/256KB、国家间 500ms 停稳 |
| 0.2.28 | 跳过本次会话不提供的地区、加 256KB 预热（慢启动） |
| 0.2.27 | 地区测速改用带 SOCKS 的上游（修全失败）、每国 15s 上限、逐国实时回调 |
| 0.2.26 | 复用单条上游 + 冷却 + 互斥（修测速后赛风连不上） |
| 0.2.25 | 赛风出口地区逐国测速（经 WARP 前置）、SOCKS 转发 128KB + TCP_NODELAY |
| 0.2.24 | Psiphon 建 tun 后回填 tunFD/VPNState（修首页误报未启用）、netstack TCP 缓冲 0→2MB |
| 0.2.23 | 出口验证误判（DialContext 尊重请求地址）、预注册改 SetCredsPaths、删除赛风直连 |
| 0.2.22 | 赛风直连优先、上游 netstack MTU 固定 1280 |
| 0.2.21 | 赛风数据面不通：连接前清理跨会话残留、newIPStack MTU 兜底 |

## 0.2.11 – 0.2.20（功能铺开阶段）

| 版本 | 内容 |
|---|---|
| 0.2.20 | 赛风「先建上游后建 tun」；出口地区列表可更新；首次启动即注册；重试收紧到 2 次/90s |
| 0.2.19 | 测速绕过隧道 DNS（主机解析 + 直连 IP + 固定 SNI），并记录失败原因 |
| 0.2.18 | 全量测速卡在第 8 个：限流 3 并发、单节点硬超时、先关 dev 再关 client、探测预算 10 分钟 |
| 0.2.17 | 节点分类二值化（双源交叉 + ASN 启发式）、测速计时修正、节点行三列显示 |
| 0.2.16 | 连接前预注册账号（修 MASQUE `no such host`）、VPN Gate 只走 WARP、超时 40s |
| 0.2.15 | 本机 IP 显示局域网地址；移除内置账号改自动注册；测速按国家/节点范围；MASQUE 日志带 colo |
| 0.2.14 | 协议热切换；局域网共享入口去重；VPN 模式 `direct` 网段生效 |
| 0.2.13 | 「测延迟」同时测速；双数据源节点分类；设置页清理；局域网共享 / 语言 / 健康守护 |
| 0.2.12 | MASQUE h2 修复与回退；OpenVPN 出口验证/重试/换点；MASQUEX2 外层 v4 + MTU 1300 |
| 0.2.11 | 连接失败收掉系统 VPN；Psiphon 本地端口与上游协议兜底；MASQUEX2；WG/AWG 收发缓冲 8MB |

## 0.2.2 – 0.2.10（打通阶段）

| 版本 | 内容 |
|---|---|
| 0.2.5–0.2.10 | 真握手测延迟；tun fd 所有权重构（修 fdsan 闪退）；MASQUE MTU；按实测速度选节点 |
| 0.2.4 | OpenVPN 出口实测速度记忆 + 150 KB/s 门槛；修侧滑退出 |
| 0.2.3 | 移除「直连节点」分支，上游只剩经 WARP（真机实测直连全超时） |
| 0.2.2 | 出口验证双端点 + IP 兜底；MTU 1160；建立每轮基线与 `docs/pitfalls.md` 纪律 |
