# 本机 Git Bash 运行版

项目根目录的 `start.bat` 固定启动同目录的 `artex-bash.exe`，忽略旧的 `ARTEX_BIN` 设置。这个本机构建在 Windows 上将 Norma 的命令执行器设为 Git Bash，覆盖 Bash 工具的同步执行、托管前台执行、后台执行及复用该执行器的自定义 command 工具。工具说明也会告知模型采用 Bash 语法。

默认解释器为 `D:\Git\bin\bash.exe`，以 `--noprofile --norc -c` 启动。可用 `ARTEX_BASH` 指定其他 Git Bash 的完整路径。Read/Write 等文件工具及直接启动 Python 的 script 工具保留原有实现。Windows 的交互 PTY 支持情况保留 SDK 原有行为。

## 重新构建

### 完整构建

安装 Git Bash、PowerShell 7、Node.js 22 和项目 `go.mod` 指定的 Go 工具链。首次构建需要能下载依赖或有完整缓存。在仓库根目录双击 `build-local.bat`。完成后窗口会显示“构建成功”或“构建失败”，失败时还会显示退出码。按任意键关闭窗口。

从终端或自动化脚本调用时，使用以下命令可直接返回退出码。标准输入被重定向或已设置 `CI` 环境变量时也会自动跳过等待。

```powershell
.\build-local.bat --no-pause
```

入口调用 `./build.sh --local-bash`。在 Windows Git Bash 中直接运行无参数的 `./build.sh` 也默认构建本机版。脚本按锁文件安装依赖，静态导出并同步到 `server/webui/dist`，再调用 `local-bash/build.ps1`。后者在独立的 Norma 副本上应用补丁，运行 Bash 测试，用 `embedui` 编译并检查新程序的 `-h` 输出。

`build-local.bat` 将本次输出写到 `data/local-bash/build.log`。已有的 `artex-bash.exe` 在替换时备份到 `data/local-bash/artex-bash.<时间戳>.exe.bak`。构建不会停止或启动服务。若旧程序被占用，先等当前任务结束，关闭旧启动窗口，再重试。成功后用根目录的 `start.bat` 启动。

跨平台标准版仍由 `./build.sh --target OS/ARCH` 或 `./build.sh --release` 在 `dist/` 下生成。Windows 标准发布包有自己的启动脚本，与源码目录分开使用。

### 只改 Go 时

确认已同步的前端资源仍然适用后，可以在仓库根目录运行以下命令跳过前端步骤。

```powershell
pwsh -NoProfile -File .\local-bash\build.ps1
```

只需重建前端时可在 Git Bash 中执行 `./build.sh --frontend-only`。这一步不会更新已经生成的 EXE。确认前端依赖与锁文件一致时，可设置 `ARTEX_SKIP_NPM_CI=1` 复用已安装依赖，仍会重新导出前端。

本机版本标记为 `dev-bash`，按项目已有规则不参与正式版一键换装。更新项目源码后，重新运行上述构建命令以保留 Bash 执行器；SDK 源码不再匹配时脚本会停止并要求复核补丁。
