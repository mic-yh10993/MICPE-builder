# NOTES.md — MICPE-builder 工作记录

## 内容门修法第七轮（2026-12-09，main 头 d6f9e48 起）

### R7-IME-7 — Component Categories 两键拷贝：条件修法，本轮未实施

- **条件**：只有当本轮新增的 `prep.cmd` regsvr32 退出码记录（`regsvr32 Msutb.dll exit=…` /
  `regsvr32 MsCtfMonitor.dll exit=…`，写进 `MICPE-startnet.log`）读到**非 0** 时，才在
  `config/Edit-MICPEHives.ps1` 的 SOFTWARE 块、三个 CLSID 的 `Copy-InstallKey` 行之后加两行：
  ```powershell
  Copy-InstallKey 'SOFTWARE' 'Classes\Component Categories\{00021490-0000-0000-C000-000000000046}' $m 'Classes\Component Categories\{00021490-0000-0000-C000-000000000046}'
  Copy-InstallKey 'SOFTWARE' 'Classes\Component Categories\{00021492-0000-0000-C000-000000000046}' $m 'Classes\Component Categories\{00021492-0000-0000-C000-000000000046}'
  ```
- **为什么是条件**：COM 激活不查 Component Categories；`regsvr32` 成功时自注册会自己建这些附属项。
  工厂 SOFTWARE 里两个键都存在，成品 base SOFTWARE 里没有，但这本身不是死因证据。
- **判定**：下一轮 run 的 startnet 日志里两行退出码任一非 0 → 下一轮加这两行；两行都是 0 → 不加。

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
