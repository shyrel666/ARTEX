# 本机 Git Bash 运行版

桌面的 `ARTEX 启动.bat` 启动项目根目录的 `artex-bash.exe`。这个本机构建在 Windows 上将 Norma 的命令执行器设为 Git Bash，覆盖 Bash 工具的同步执行、托管前台执行、后台执行及复用该执行器的自定义 command 工具。工具说明也会告知模型采用 Bash 语法。

默认解释器为 `D:\Git\bin\bash.exe`，以 `--noprofile --norc -c` 启动。桌面 BAT 通过 `ARTEX_BASH` 明确设置这个路径。Read/Write 等文件工具及直接启动 Python 的 script 工具保留原有实现。Windows 的交互 PTY 支持情况保留 SDK 原有行为。

## 重新构建

完整步骤：

1. **只改了 Go 源码** → 跳到第 3 步。**改了前端（web/ 下的页面或组件）** → 必须走第 2 步，因为 `build.ps1` 复用 `server/webui/dist` 里已有的静态资源，不会重新编译前端。
2. **前端构建并同步**（项目根目录）：
   ```bash
   cd web && NEXT_EXPORT=1 npm run build
   cd ..
   rm -rf server/webui/dist && mkdir -p server/webui/dist && cp -a web/out/. server/webui/dist/
   ```
   注意：Windows 上 `npm run build:static` 会报错（`NEXT_EXPORT=1` 是 POSIX 写法，npm 在 Windows 用 cmd 执行不认识），所以用 `NEXT_EXPORT=1 npm run build` 代替，效果相同（静态导出到 `web/out`）。
3. **后端构建**（PowerShell 7，项目根目录）：
   ```powershell
   pwsh -NoProfile -File .\local-bash\build.ps1
   ```
   脚本固定使用 Go 1.27.4，先通过实际 SDK 工具验证 Bash、工作目录、中文和空格路径、引号、heredoc、环境变量、退出码与后台执行，然后复用 `server/webui/dist` 构建程序。SDK 副本和独立 Go modfile 仅用于本机构建，不修改共享 Go 模块缓存或项目的 go.mod。生成文件位于 `data/local-bash/`，原版 `artex.exe` 保留，旧 `artex-bash.exe` 自动备份为 `data/local-bash/artex-bash.<时间戳>.exe.bak`。
4. **重启服务**：关闭原启动窗口（Ctrl+C），双击桌面 `ARTEX 启动.bat`。已有服务在运行时再次双击 BAT 只打开浏览器，不会中断正在进行的任务。

本机版本标记为 `dev-bash`，按项目已有规则不参与正式版一键换装。更新项目源码后，重新运行上述构建命令以保留 Bash 执行器；SDK 源码不再匹配时脚本会停止并要求复核补丁。
