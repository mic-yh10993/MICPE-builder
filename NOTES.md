# NOTES.md — MICPE-builder 工作记录

## 内容门修法第七轮（2026-12-09，main 头 d6f9e48 起）

### R7-IME-7 — Component Categories 两键拷贝：条件修法，接线到文件化 verdict（R8-IME-1）

- **条件**（不变，自第七轮）：只有当本轮新增的 `prep.cmd` regsvr32 退出码记录（`regsvr32 Msutb.dll exit=…` /
  `regsvr32 MsCtfMonitor.dll exit=…`）读到**非 0** 时，才在
  `config/Edit-MICPEHives.ps1` 的 SOFTWARE 块、三个 CLSID 的 `Copy-InstallKey` 行之后加两行：
  ```powershell
  Copy-InstallKey 'SOFTWARE' 'Classes\Component Categories\{00021490-0000-0000-C000-000000000046}' $m 'Classes\Component Categories\{00021490-0000-0000-C000-000000000046}'
  Copy-InstallKey 'SOFTWARE' 'Classes\Component Categories\{00021492-0000-0000-C000-000000000046}' $m 'Classes\Component Categories\{00021492-0000-0000-C000-000000000046}'
  ```
- **为什么是条件**：COM 激活不查 Component Categories；`regsvr32` 成功时自注册会自己建这些附属项。
  工厂 SOFTWARE 里两个键都存在，成品 base SOFTWARE 里没有，但这本身不是死因证据。
- **证据源（第八轮 R8-IME-1 接线）**：退出码不再只看 `MICPE-startnet.log`——run 122 证明那两行
  会被 §10 的 tasklist 全表顶出可视区。`prep.cmd` 现把两行退出码同步写进
  `%WinDir%\Temp\prep-verdict.txt`（只含 verdict 行与 SKIPPED 行），`config/input-probe.cmd`
  §12 把该文件 type 回探针日志（`[BEGIN prep-verdict-readback]` … `[END prep-verdict-readback]`）。
  判定以 probe 日志 §12 的两行为准。
- **判定**：下一轮 run 的 probe 日志 §12 里两行退出码任一非 0 → 下一轮加这两行；两行都是 0 → 不加；
  §12 出现 `prep-verdict.txt: MISSING` → prep.cmd 未记录退出码，条件无法判定，不得按“0”处理、不得补键。

### R-A4 — MMDeviceEnumerator CLSID：已核查，已实施

- 工厂 SOFTWARE hive 有 `Classes\CLSID\{BCDE0395-E52F-467C-8E3D-C4579291692E}`
 （`(Default)` = "MMDeviceEnumerator class"，`InProcServer32` = `%SystemRoot%\System32\MMDevApi.dll`，
  ThreadingModel = Both），用 regipy 对工厂 hive 与旧成品样本 SOFTWARE 离线核实。
- 旧成品样本 SOFTWARE 里该键也在（base 自带），所以本次加的 `-Critical` 拷贝是幂等的，
  作用是防将来 base 一换静默丢失；`Build-MICPE.ps1` 同步加了读回断言。
- IPolicyConfig CLSID `{294935CE-F637-4E7C-A41B-AB255460B862}` 工厂值：
  `InProcServer32` = `X:\Windows\System32\AudioSes.dll`，ThreadingModel = Both（仅运行时取证用，未加拷贝）。

### _wait_probe_console_closed — 已定位并修（worker-c §3.3 观察）

- run 121 `startnet-log-2.png` 里重 type 时 probe pager 窗口仍在 cmd 背后：旧的确认帧间隔 6 秒
  小于 pager 翻页周期 8 秒（`input-probe-show.cmd` `:nextpage`，`ping -n 9`），两帧可落在同一页内
  误判 clean+still；且两个调用点都忽略了返回值，超时 0/2 也静默通过。
- 修法：第一帧 clean-still 后等 10 秒再取确认帧（>8 秒周期，翻页必然发生）；超时返回 <2 时写 WARNING；
  两处调用点记录返回值。见 `scripts/qemu_verify.py` 的 `_wait_probe_console_closed`。

## 内容门修法第八轮 — IME worker-b（R8-IME-1/2，2026-12-09，main 头 4a05c35 起）

- R8-IME-1：`prep.cmd` 把两行 regsvr32 退出码同步写进 `%WinDir%\Temp\prep-verdict.txt`
  （只含 verdict 行与 SKIPPED 行），`config/input-probe.cmd` §12 把该文件 type 回探针日志；
  R7-IME-7 的 Component Categories 条件不变，证据源改为 probe 日志 §12（见上节）。
- R8-IME-2：`scripts/qemu_verify.py` 的 ChsIME `-Embedding` 探针在 -2 截图后重打
  `echo CHSIME-EXIT=%errorlevel%` 并单独截图 `ime-chsime-exitcode-3.png`；-3 帧无该行时
  走与 ctfmon 探针同款的 wmic 看门狗兜底（第二 cmd 杀 ChsIME、Alt+Tab 切回、重打）。
- 本轮未动：policy 路线、DWM 开关、WOW64 清单、wow64base/wow64con；未推 main、未触发 CI。

## repair-209 第1批（2026-12-27，run 426）

- 单 commit `5c6c011`（repair45/merge，publish=false）：95 个 WOW64 文件（WB2
  SysWOW64_Basic 差集）+ `config/compat-smoke.cmd`（95 文件 census + DiskGenius
  有界启动/exit 码）+ 门接线（input-probe 调用、evtx-rescue 抢救 compat209.txt、
  qemu_verify 解析 compat209_census_present / diskgenius_alive）。本地
  TestRepair209Batch1 2/2 过。外壳经 latest 取 v0.7.16（zip 3,546,272B，
  SHA256 b481e756…19fdf2，构建日志 digest 验过）。
- 结果四层：build success、gate-proof success、office-capture skipped、
  publish skipped（publish=false）；QEMU BIOS+UEFI 双路 failure，未 publish。
- QEMU 双路开机即蓝屏 Stop code 0xc000021a（BIOS frame-008 亲看；UEFI 停在
  TianoCore 转圈后 QEMU exited code 0），桌面未呈现。compat209 未运行：
  census present/95 无 PE 实测值（构建日志侧 95 中 clb.dll、run64.exe 不在
  install.wim 被 skip，其余 93 个已提取），DiskGenius alive/exit 码无数据。
  Word/中文/音量本轮未测到（开机阶段即死，非内容门判定）。
- 本轮相对 run 425 两个变量同时变：外壳 v0.7.15→v0.7.16 + 95 文件。
  0xc000021a 归属未判，下一步判别建议：同 commit 以 shell_tag=v0.7.15
  重跑一次（或反之去掉 95 文件）二分，勿直接猜文件。

## repair-209 95文件蓝屏二分定罪（2026-12-27，runs 428-440）
- 触发：SysWOW64/wldap32.dll 单文件 0xc000021a（run439单文件蓝屏，BIOS frame-008亲看stop code；链：428 A47未蓝屏/429 B48蓝/430 B1未/431 B2蓝/432 C1未/433 C2蓝/434 D1未/435 D2蓝/436 E1未/437 ulib+webio+wldap32蓝/438 ulib+webio未/439 wldap32蓝）。机理未判，疑KnownDlls32/底包注册表差异，与gdiplus/comdlg32同入硬禁，批次4禁区复审一并查。
- 保留94文件（6a6d7a4）run440全程：build/gate-proof success、publish skipped、QEMU双路内容门failure、desktop双路True未蓝屏；compat209 census 92/94 missing clb/run64（不在install.wim），DiskGenius双路exit -1073741819 (0xC0000005) EXITED-EARLY alive=False；Word双路False、中文CI双路False、音量BIOS True/UEFI False（同425基线）；首帧约305-309s仍在。

## DWM204 单变量判别 — run 506（2027-01-01，parallel/dwm-bisect fb8f1de，Manual，publish=false）
- 先报三项：run502 Word 双路 False、中文双路全 False、音量 sndvol 双路 False；run506 BIOS Word False、中文全 False、音量 sndvol_window=True；UEFI 桌面未呈现（QEMU exited during boot code 0，末帧黑屏+光标亲看），三项未测到不记失败。
- 探针（probe-only，映像行为不变）：com-probe 新增 DWM204——当前 station/desktop、WinSta0/Default/Winlogon/Disconnect 安全描述符（owner/group/DACL ACE+SDDL）、Themes/UxSms 服务面（SCM+注册表，只读不启停）、dwm.exe 三档 lpDesktop 对照（inherit/WinSta0\Default/WinSta0\Winlogon，仅此一变量，启动臂每开机一次、x64 only）。本地 TestDwm204StationDesktop 2/2；CI build/gate-proof success、publish skipped、QEMU 双路 failure（内容门未齐+UEFI 早退）。
- BIOS 证据（Range 提取 summary+rescued 日志，未下 ISO/WIM）：station=WinSta0、desktop=Default；WinSta0 DACL 12 ACE（含 S-1-5-96-0-1、S-1-5-90-0-1、RC/BA/SY），Default 7 ACE（96/90/RC/SY 0xF01FF），Winlogon 仅 BA+SY、Disconnect 仅 SY，三桌面 open-read/open-create-switch 均 gle=0。Themes RUNNING（state=4、start=2、LocalSystem、svchost netsvcs、themeservice.dll、netsvcs member=1、AllowStart rc=0）；UxSms OpenService gle=1060、注册表不存在（22631 已移除，预期）。
- 对照结果：三档 dwm.exe 均 CreateProcess 成功后 exit=0x80070005（281/938/610ms）、composition=0。结论：station/desktop ACL 与桌面指派不是门，Themes 服务面健康；拒绝发生在 dwm 内部。下一单变量：token/account 面（DWM-0/Window Manager 组，以 DWM 账户 token 拉 dwm）或 ApiPort/MPCManager 连接 ACL。UEFI 早退无 rescued 日志、BIOS 同探针桌面存活，归属未判。
- 证据：~/workspace/micpe-builder-bisect/content-gates-repair-45/run506-dwm/（verdict.md、bios/、uefi/、range_extract.py）。

## DWM205 token/account 单变量判别 — run 515（2027-01-01，parallel/dwm-bisect 509c573，Manual，publish=false）
- 先报三项：BIOS Word False、中文全 False、音量 sndvol_window=True、desktop=True 首帧 4781ms；UEFI Word False、中文全 False、音量 sndvol_window=False、desktop=True 首帧 4578ms（tray_single 双路 True）。QEMU 内容门层，VMware 未验，中间变体不可下载实测。
- 探针（probe-only）：com-probe DWM205 token census + DWM-0/DWM-1/Window Manager Group lookup + LSA logon sessions + 三臂 token 单变量（A baseline / B dup+session pin / C restricted S-1-5-90-0）。本地 TestDwm204+TestDwm205 4/4；CI build/gate-proof success、publish skipped、QEMU 双路 failure。
- census 双路一致：SYSTEM token groups=5、无 90-0/90-0-session 组、无 logon SID；DWM-0/DWM-1/Window Manager Group 与 S-1-5-90-0/-1 全 gle=1332，S-1-5-96-0-1=UMFD-1 可解析；LSA 6 sessions 无 DWM 账户 session。
- 三臂：A exit=0x80070005 comp=0 复现；B/C token 构造全成功但 CreateProcessWithTokenW 双路 gle=1060，dwm 未拉起——token 内容未判（疑 seclogon 服务缺失，待 census），account 面缺失事实成立。下一步：同 token 改 CreateProcessAsUserW + census seclogon。
- 证据：~/workspace/micpe-builder-bisect/content-gates-repair-45/run515-dwm/（verdict.md、bios/、uefi/；Range 提取，未下 ISO/WIM）。

## DWM205 CreateProcessAsUserW 单变量判别 — run 519（2027-01-01，parallel/dwm-bisect 4323733，Manual，publish=false）
- 先报三项：BIOS Word False、中文全 False、音量 sndvol_window=True、desktop=True 首帧 4547ms；UEFI Word False、中文全 False、音量 sndvol_window=False、desktop=True 首帧 4968ms（tray_single 双路 True）。QEMU 内容门层，VMware 未验，中间变体不可下载实测。与 run515 基线一致无回归。
- 探针（probe-only）：同 run515 B/C token 仅启动 API 换 CreateProcessAsUserW（lpDesktop inherit 不变）+ SeIncreaseQuotaPrivilege 启用/恢复记录 + 只读 seclogon census。本地 TestDwm204+TestDwm205 5/5、stub clang 语法过；CI build/gate-proof success、publish skipped、QEMU 双路 failure。
- seclogon census 双路一致：present=0 open-gle=1060、注册表 Services\seclogon open-rc=2、seclogon.dll 不存在（dll-gle=2）——run515 WithToken gle=1060 归属坐实为 Secondary Logon 服务未注册+dll 缺失，与 token 内容无关。
- AsUser 两臂：特权启用/恢复双路 ok=1 gle=0（含 SeIncreaseQuota，初始 assign/quota 均 0）；A exit=0x80070005 comp=0 复现；B dup+session pin 双路 created 后 exit=0x80070005（1093/234ms）comp=0；C restricted S-1-5-90-0 双路 created 后 exit=0xC0000022（156/141ms）comp=0。
- 判读：启动机制面与本轮可构造的 token 内容变体清除；C 只是 restricting SID 不等于真实 DWM-<n> token，账户/session 创建面仍未被直接测到。下一步单变量：ApiPort/MPCManager 对象目录+SD/DACL 只读 census，看 ACL 是否只认 S-1-5-90-0-1。
- 证据：~/workspace/micpe-builder-bisect/content-gates-repair-45/run519-dwm/（verdict.md、bios/、uefi/、range_extract.py；Range 提取，未下 ISO/WIM）。

## DWM206 ApiPort/MPCManager 连接 ACL 只读 census — run 522（2027-01-02，34fbc10，Manual，publish=false）
- 探针（probe-only 只读）：NT 对象目录枚举（\、\Windows、\Sessions、\Sessions\1{,\Windows,\Windows\WindowStations,\BaseNamedObjects}、\RPC Control、\BaseNamedObjects、\KernelObjects）+ 目录 SD/DACL/SDDL 读回 + 候选名目录打开探测（不连 ALPC）+ MPCManager 注册表 SD 解码 + CoreMessagingRegistrar census。本地 TestDwm204+205+206 7/7、stub clang 语法过；CI build/gate-proof success、publish skipped、QEMU 双路 failure（内容门）。
- 先报三项：BIOS desktop=True 首帧 7109ms、Word False、中文全 False、音量 True；UEFI desktop=True 首帧 6157ms、Word False、中文全 False、音量 False。无回归，DWM205 对照 A/B 0x80070005、C 0xC0000022、comp=0 双路。
- census 双路一致：ApiPort 在 \Windows 与 \Sessions\1\Windows 均为 ALPC Port（探测 0xC0000024 TYPE_MISMATCH），SbApiPort 同在，DwmApiPort 不存在（0xC0000034）；\Sessions\1\Windows DACL Everyone CCDCRC + SYSTEM 全权 + S-1-5-90-0-1 全权（\Windows 为 90-0-0），目录 ACL 不设 90-only 门。MPCManager 无同名端口（RPC/BNO/session-BNO 均 0xC0000034），CoreMessagingRegistrar RUNNING；注册表 MPCManager SD 有效 220B，ACE=CO/IU/SY/BA/capability×2，无 90 组、SYSTEM 全权。TransientObjects 共 6 子键，WM_RegistrarServer 与 WM_WindowManagerRPC\Server 未解码。
- 判读：ApiPort/MPCManager 连接 ACL 只读可达面清除；ApiPort 对象自身 SD 用户态无只读路径（句柄仅 CSRSS）。下一步：只读解码 WM_* 两条 TransientObjects SD，阴性即定罪 DWM 账户/session 创建面（winlogon 链）。
- 证据：~/workspace/micpe-builder-bisect/content-gates-repair-45/run522-dwm/（verdict.md、bios/、uefi/；Range 提取，未下 ISO/WIM，home 余 49G）。

## run524 DWM207 WM_* TransientObjects SD 解码（2027-01-02）
- commit f024a18，run 524（id 53202297934），Manual、publish=false，未碰合并线；gate-proof/build success，QEMU 双路 failure（内容门未齐），publish skipped。本地 TestDwm204+205+206+207 9/9。
- 先报三项：BIOS desktop=True 首帧 6000ms、Word False、中文全 False、音量 True；UEFI desktop=True 首帧 5234ms、Word False、中文全 False、音量 False。无回归，DWM205 对照 A/B 0x80070005、C 0xC0000022、comp=0 双路。
- census 双路逐条一致：显式裸名开 WM_* 三键 rc=2（真键名带 %5C 编码前缀），递归 walk 解全部 6 子键；6/6 SD valid，verdict 全 has90=0 hasSystem=1。WM_RegistrarServer 264B/8ACE（CO/IU GR/AU GR/SY 全权/BA 全权/capability+AC GR）；WM_WindowManagerRPC\Server 132B/4ACE（D:P CO/SY/BA/service-SID 全权，无 IU）。
- 判读：TransientObjects SD 面整体清除，连接 ACL 只读可达面全阴性；剩余 DWM 账户/session 创建面（winlogon 链，run515 已证从未创建）或 ApiPort 对象自身 SD（用户态无只读路径）。下一步：账户/session 创建面 census 先行。
- 证据：~/workspace/micpe-builder-bisect/content-gates-repair-45/run524-dwm/（verdict.md、bios/、uefi/；Range 提取，未下 ISO/WIM，home 余 49G）。

## run526 DWM208 账户/session 创建面 census (2027-01-02)
- commit 022543e, run 526 (id 53216781605), Manual,
  publish=false, 未碰合并线; gate-proof/build success,
  QEMU 双路 failure (内容门未齐), publish skipped.
  本地 TestDwm20* 11/11, stub gcc 语法过.
- 先报三项: BIOS desktop=True 首帧 4828ms, Word False,
  中文 False, 音量 True; UEFI 首帧 4203ms, Word False,
  中文全 False, 音量 False. 无回归, DWM204/205 对照
  A/B 0x80070005, C 0xC0000022, comp=0 双路.
- census 双路一致: DWM-0/1/Window Manager Group 与
  S-1-5-90-0(-0/-1) lookup 全 1332; UMFD-0/1 与
  S-1-5-96-0-0/-1 ok. SAM Users 仅 4 内置账户,
  ProfileList 仅 18/19/20, DWM/UMFD 均不在 SAM/Profile
  (烘焙模型清除); LSA Policy Accounts 含 S-1-5-90-0
  权利条目已烘焙. DWM 键仅 DwmInitSessionActivityId,
  OneCoreNoBootDWM absent, MiniNT 键在; LSM/DcomLaunch
  RUNNING, TermService/SessionEnv/UmRdpService 1060;
  dwminit/lsalso/termsrv 缺席, lsm/umpo 在. WTS 2
  sessions user 空; fontdrvhost 双 session UMFD 持 96
  组+logon SID, winlogon x2 SYSTEM 无 logon SID.
- 判读: 缺运行时合成 DWM logon session; Manual 档
  winlogon 从未被要求启动 DWM, 账户缺席与配置相容.
  下一步单变量: OneCoreNoBootDWM=0 + dwminit 仍移出
  System32, 看 winlogon 是否合成 DWM-1.
- 证据: ~/workspace/micpe-builder-bisect/content-gates-repair-45/run526-dwm/ (verdict.md, bios/, uefi/; Range 提取, 未下 ISO/WIM, home 余 49G).

## run531 DWM209 OneCoreNoBootDWM=0 触发 (2027-01-02)
- 6539cb5 Manual publish=false; gate-proof/build success,
  QEMU 双路 failure (内容门), publish skipped.
- 三项: BIOS desktop 首帧3687ms Word F 中文 F 音量 T;
  UEFI 首帧5109ms Word F 中文 F 音量 F. 无回归.
- 探针自证 OneCoreNoBootDWM dword=0 双路, DWM-0/1
  lookup 仍 1332, UMFD ok, comp=0.
- 判读: 触发值单独不合成 DWM-1, 该面清除; 剩余
  MiniNT 门控或 dwminit 本体. 证据 run531-dwm/verdict.md
  (bisect 目录).

## run534 DWM210 MiniNT 只读 census (2027-01-02)
- 89eea8a Manual publish=false; gate-proof/build success,
  QEMU 双路 failure (内容门), publish skipped.
- 三项: BIOS desktop 首帧4985ms Word F 中文 F 音量 T;
  UEFI 首帧6953ms Word F 中文 F 音量 F. 无回归.
- MiniNT 空键与 MININT 启动项同源, SetupInProgress=1;
  winlogon 引用 MiniNT x2/UMFD- x1, 不引用 dwminit/
  DWM-/OneCoreNoBootDWM; dwm.exe 引用 dwminit.
  DWM lookup 仍 1332, UMFD ok, comp=0.
- 判读: 不单变量动 MiniNT (删键无效/去启动项风险大),
  转 dwminit 本体执行者面. 证据 run534-dwm/verdict.md
  (bisect 目录).

## run535 DWM211 dwminit 执行者面 census (2027-01-02)
- bf0eb9a Manual publish=false, gate/build success, QEMU 双路
  内容门 failure, publish skipped; 三项 BIOS Word F 中文 F
  音量 T / UEFI Word F 中文 F 音量 F, desktop 双 True 无回归.
- dwminit 导出7 (DwmpCreateSessionProcess/NotifyUserLogon/
  Logoff/TerminateSessionProcess/IsInitialSessionInteractive/
  WinlogonMouseThread x2); 18 候选无一导入 dwminit, 导出名
  引用仅 winlogon 6/7 + wininit 4/7 = 动态加载执行者;
  UxSms/DWM 服务不存在, Themes RUNNING, KnownDLLs/Notify
  无 dwminit, 系统进程无一加载 dwminit. OneCoreNoBootDWM
  字符串只在 dwminit 本体.
- 判读: 缺文件落点/触发非缺执行者; 下一步 dwminit 回
  System32 + OneCoreNoBootDWM=0 现组合单变量 (须用户同意).
  证据 bisect content-gates-repair-45/run535-dwm/verdict.md.

## run538 DWM212 dwminit back in System32 new combo (2027-01-02)
- 24511b5 Manual publish=false; gate-proof/build success, QEMU
  both failure, publish skipped. Single variable vs run535:
  dwminit.dll in System32 (probe copy kept), OneCoreNoBootDWM=0.
- DWM-1 synthesized both legs (lookup ok=1 S-1-5-90-0-1,
  dwm-lookup-ok=1 vs 1332 in 535) BUT logon-init failure
  dialog both legs (frames seen), desktop_candidate=False,
  comp=0, Word/IME/volume not measured. Account face cured,
  logon-init face not; failure after synthesis, before
  composition. Next: dwminit internal execution census or
  disable prep manual dwm start single variable.

## dwm213 run542 verdict
Manual publish=false, intermediate. Closure missing=0 (dwminit 34+6, dwm 52+6); ApiPort present, DwmApiPort absent; winlogon/csrss sessions 1..26+ respawn loop, all winlogon SYSTEM has90=0 dwminit loaded, dwm only exited (gle87), comp=0, desktop false both legs, Word/IME/volume unmeasured. Next: disable prep manual dwm / cap census session<=1.

## dwm214 run544 verdict
Manual publish=false, intermediate, VMware untested. Prep manual dwm launch removed (winlogon chain only); both legs still logon-init failure dialog, desktop false, Word/IME/volume unmeasured. Manual launch cleared. Next: census cap session<=1 / dwminit return-code face.
