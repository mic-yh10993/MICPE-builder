# MICPE 工具与资产清单（repair-208，2026-12-20）

构建按清单驱动：二进制不进 git，全部走 MICPE-builder 的 Release 资产，
CI 下载后逐项验 SHA256 再入映像。增减工具 = 改本清单 + 换 Release 资产
（`config/micpe-tools-manifest.txt` 为逐文件哈希清单，与本表同步生成）。

## PE 工具包（Release 标签 `micpe-tools-20261220`）

资产：`micpe-tools-20261220.zip`（30,273,751 B，SHA256 `ab0391eb0be1fd6221a65370b15dbe3724fb934343cfbf80806004e6cb943c27`），
入映像 `%ProgramFiles%\MICPE-Tools\`（按工具分子目录、保持原相对结构；
单文件工具落 MICPE-Tools 根）。快捷方式由 PECMD.ini 在开机时清空重建
（中文名、目标存在性校验）。

| 名称 | 分类 | 来源 | 文件数 | 体积(B) | 主程序 SHA256 | 快捷方式 | 主程序 |
|---|---|---|---|---|---|---|---|
| 7-Zip 压缩软件 | 文件工具 | 开源 7-Zip（LGPL），用户工具包 2026-12-20 | 10 文件 | 4,910,009 | `1ea0839c8dc95ad2…` | Programs\文件工具\7-Zip 文件管理器 | 7zFM.exe |
| BOOTICE 引导管理 | 引导工具 | 用户工具包 | 单文件 | 501,248 | `e1cb831ac9213b52…` | Programs\引导工具\BOOTICE 引导修复 | BOOTICE.exe |
| DiskGenius 分区工具 | 分区工具 | 用户工具包 | 单文件 | 8,941,869 | `ab67f9e575a089bf…` | Programs\分区工具\DiskGenius 分区工具 | DiskGenius.exe |
| Dism++ 系统维护 | PE工具 | 用户工具包（Dism++ 官方） | 14 文件 | 3,465,011 | `16bbdb339173d25b…` | Programs\PE工具\Dism++ | Dism++x64.exe |
| CGI 一键备份还原 | 备份还原 | 用户工具包（含 Ghost64/EasyGhost/GhostExp） | 20 文件 | 21,202,420 | `78615e1bad366873…` | Programs\备份还原\CGI 备份还原 | GP.EXE |
| GoHash 哈希校验 | PE工具 | 用户工具包 | 单文件 | 126,976 | `2f694952db8809a5…` | Programs\PE工具\GoHash 哈希校验 | GoHash.EXE |
| MEMTEST 内存检测 | 硬件检测 | 用户工具包 | 单文件 | 24,576 | `b97fd4e0cb8f6af7…` | Programs\硬件检测\MEMTEST 内存检测 | MEMTEST.EXE |
| WimTool 映像工具 | PE工具 | 用户工具包 | 5 文件 | 913,408 | `0485ef319755e22b…` | Programs\PE工具\WimTool 映像工具 | WimTool.EXE |
| WinNTSetup 系统安装 | 安装维护 | 用户工具包 | 40 文件 | 7,163,760 | `1b9ad3c7620506de…` | Programs\安装维护\WinNTSetup 系统安装 | WinNTSetup.exe |
| WinosInfo 系统信息 | 硬件检测 | 用户工具包 | 单文件 | 580,096 | `7ad57e00f6498684…` | Programs\硬件检测\WinosInfo 系统信息 | WinosInfo.exe |
| CPU-Z 硬件检测 | 硬件检测 | 用户工具包 | 单文件 | 1,439,936 | `b226a1c57a20676c…` | Programs\硬件检测\CPU-Z | cpuz.exe |
| 屏幕键盘 | PE工具 | 用户工具包（FreeVK.ini 原样） | 2 文件 | 547,771 | `29c026b51758b809…` | Programs\PE工具\屏幕键盘 | KeyBoard.exe |

依赖说明：工具均为绿色单机程序，无安装依赖；GhostCGI 自带 pecmd.exe 保留供 CGI.ini 使用；
Dism++ 含 amd64 插件目录（CBSHost/NCleaner/wimgapi 等）随包入映像；
KeyBoard 的 FreeVK.ini 原样复制不得改。

## 浏览器 SkyKakapo（Release 标签 `micpe-browser-skykakapo-162.0.2`，repair-208bh）

用户 2026-12-25 指令集成 tete009 Firefox 便携版、极度轻量、不到 100M。
tete009 的 Firefox Private Builds 已因 Mozilla 商标规范停发，后继产品改名
**SkyKakapo**（官方页 https://tete009.pages.dev/en-US/software 明示）。
当前版 162.0.2 [2026122119 en-US win64 sse3 cspgo]，官方 archive
`skykakapo-162.0.2-2026122119.en-US.win64-sse3-cspgo.7z` 96,278,858 B
（91.82 MiB），SHA256 `4e7e933eab75b4e59ce7ff3dbcba02b61c7396ea30d8c63548406a00134dd3ca`，
下载目录 https://sourceforge.net/projects/skykakapo/files/162.0.2/ 。
三口径分开算：官方 archive 91.82 MiB；全量解压 380,885,123 B（363.24 MiB）；
精简 tier2（54 文件、326,967,694 B）松散入 WIM 的 LZX 增量实测 117.98 MiB 超限，
故 tier2 重压为 archive 入 WIM：资产
`micpe-browser-skykakapo-162.0.2-tier2.7z` 82,905,046 B（79.06 MiB），
SHA256 `bf3ad9eb828d966fd5747c113927f902a3a8c39ed4361f9ef556a9344101ce16`，
WIM/ISO 增量约 79.1 MiB。逐文件清单 `config/micpe-browser-manifest.txt`，
CI 下载验 archive 哈希、解压暂存逐文件验哈希后才入映像。

| 名称 | 分类 | 来源 | 文件数 | 体积(B) | 主程序 SHA256 | 快捷方式 | 主程序 |
|---|---|---|---|---|---|---|---|
| SkyKakapo 浏览器 162.0.2 | 网络工具 | tete009 官方（MPL-2.0 主体，LICENSE/COPYING 随包保留） | 54 文件 | 326,967,694（解压）/ 82,905,046（archive） | `e3010962edbf0bc2…` | Programs\网络工具\SkyKakapo 浏览器 + 桌面 | skykakapo.exe |

精简删除（tier1 必删 + tier2 建议删）：Source/ 补丁源码、uninstall/helper、
crashreporter（构建期已禁用上报）、pingsender、default-browser-agent、
precomplete/removed-files（--disable-updater）、dxcompiler（WebGPU，PE 无 GPU
驱动跑不起来）、onnxruntime/mozinference（本地 ML，autoconfig 关入口）、
Twemoji 字体、notification-helper、nmhproxy、装饰图。保留媒体解码
（gkcodecs/mozavcodec）、ANGLE（libEGL/libGLESv2，软件渲染）、ClearKey、
VC 运行时（包内自带 x64）。

运行形态（repair-208bi，用户 2026-12-25 17:02 拍板）：54 文件松散直入
WIM `%ProgramFiles%\SkyKakapo\`（增量约 118MiB 已接受；run 421 archive
解压到 513MB X: RAM 盘因 FBWF scratch 不足失败，解压链已去掉）。构建期
仍从 Release 下载 slim archive 并验 archive+逐文件 manifest 哈希后松散
入映像；快捷方式与默认浏览器动词经 `System32\micpe-browser.cmd` 启动。便携模式
`tmemutil.ini` Portable=1，profile 落程序目录 PortableData（RAM 盘，随会话
消亡）；`micpe.cfg` autoconfig 锁更新/遥测/默认浏览器提示/ML 入口并强制
软件渲染。默认浏览器注册表（SkyKakapoHTML/SkyKakapoURL、http/https、
Capabilities、App Paths）CI 挂载导入，DEFAULT hive UserChoice 已删。
系统侧依赖（D3DCompiler_47、d3d11/dxgi/d2d1/DWrite、d3d10warp WARP、
WindowsCodecs、propsys、cfgmgr32、ktmw32、bcryptprimitives、dbghelp 等）
见 `config/browser-files.txt`，同 build install.wim 取、最终映像硬断言。
中文 UI 现实：包内只有 en-US（官方不带语言包），网页中文与系统 IME 不受影响；
zh-CN langpack 为可选增量，未集成。

## Office（Release 标签 `micpe-office-2016-slim`）

资产：`office2016-slim.7z`（SHA256 `8a5ec5d7d8b77303029769f2f9e043b5f6c98e0cdd7cf5d6b56dc8e2ef6301f7`，
原 MIC-PE 仓库 app/office 分卷 .001/.002 合并件，迁移后 builder 不再依赖 MIC-PE）。
入映像 `%ProgramFiles%\Office2016\`。构建期对 XLLEX.DLL 做版本对齐
（精简包混版：XLLEX 16.0.4266.1001 vs EXCEL 16.0.5478.1002，
`tools/patch-xllex-version.py` 对齐 FileVersion 字符串后验读回）。

## 系统组件（同 build install.wim 取文件，非 Release 资产）

- 旧版 Windows 照片查看器：`config/photoviewer-files.txt` 清单 + PhotoViewer.FileAssoc.Tiff 注册表（CI 挂载导入）。
- 旧版 Windows Media Player：`config/wmp-files.txt` 清单（413 条）+ WMP11.AssocFile.* 注册表。
- PECMD 4.0 x64（GhostCGI 自带 mdyblog 构建）：System32\PECMD.exe，SHA256 `79d8da20850b7c1d3e7c1dbae3e90d4470685a7d6d375d09007f3e25eff3e4e0`（1,173,504 B），CI 钉版校验。
