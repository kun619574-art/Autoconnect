# DGUT Autoconnect

彦祖们迪丽热巴们每天早上打开电脑 都要花上几十秒的时间登录校园网 四年下来 时间也是会积累的 所以这个小东西就是为了让我们一打开电脑 就能自动连上需要portal认证的校园网 不过目前还只是个人版本 距离推广更多portal 产品化还有些距离 我也才知道一个工程化的产品工序并不简单 我会慢慢改进的 希望能帮助到各位彦祖跟热巴 :)

这是一个 Windows 后台自动认证校园网的个人工具，目前主要适配莞工校园网 `莞工全光无线` 和认证门户 `login.dgut.edu.cn`。

脚本会在本机运行，不上传账号密码。校园网密码通过 Windows DPAPI 加密后保存在本机当前用户下。

## 功能

1. 检查当前 Wi-Fi 是否为配置中的校园网。
2. 如果没有连接目标 Wi-Fi，尝试让 Windows 连接已保存的 Wi-Fi 配置。
3. 检查当前是否已经可以访问互联网。
4. 如果被校园网认证页拦截，自动发现 portal URL。
5. 请求 `pageInfo`，按认证页面逻辑构造加密密码参数，并提交 `login`。
6. 轮询 `getOnlineUserInfo`，确认账号已经上线。
7. 最后再次做连通性检查，确认真正能上网后退出。

## 文件说明

- `autoconnect.py`：主程序。
- `config.example.json`：可以上传到 GitHub 的配置模板。
- `config.json`：本机真实配置，可能包含学号，不要提交。
- `setup_credentials.ps1`：保存账号，并用 Windows DPAPI 加密保存密码。
- `install_task.ps1`：安装隐藏的 Windows 计划任务。
- `connect_now.cmd`：手动执行一次连接。
- `run_once.ps1`：PowerShell 手动执行入口。
- `diagnose.cmd` / `diagnose.ps1`：诊断当前任务和配置状态。
- `uninstall_task.ps1`：卸载计划任务。
- `logs/`：运行日志，不要提交。
- `secrets/`：本机加密密码文件，不要提交。

## 安装

在当前文件夹打开 PowerShell，执行：

```powershell
.\setup_credentials.ps1
.\install_task.ps1
```

安装完成后会创建计划任务 `DGUT Autoconnect`。它会在 Windows 登录时运行，并每 3 分钟检查一次网络状态。

## 手动运行

手动执行一次：

```powershell
.\connect_now.cmd
```

显示详细日志：

```powershell
.\run_once.ps1 -VerboseLog
```

只检测流程，不提交账号密码：

```powershell
.\run_once.ps1 -DryRun -VerboseLog
```

## 日志

主日志位置：

```text
logs\autoconnect.log
```

失败响应快照位置：

```text
logs\failures\
```

日志会尽量避免记录密码、完整 `queryString`、完整 `userIndex`、Cookie 和认证头。但日志仍可能包含本机路径、SSID、portal 地址、时间和网络行为，所以不要公开上传日志。

## 安全说明

- 密码使用 Windows DPAPI 加密保存，一般只能由同一台电脑、同一个 Windows 用户解密。
- `config.json` 可能包含学号，已经被 `.gitignore` 忽略，不应提交。
- `secrets\password.txt` 虽然是加密文件，但仍然属于本机私密材料，不应提交。
- HAR、录屏、日志可能包含账号标识、portal 查询参数、MAC/IP 类信息或屏幕隐私，不应提交。
- 当前脚本默认使用 HTTP 访问校园网 portal。密码参数会按 portal 的 RSA 流程加密，但 HTTP 本身没有 TLS 传输保护。如果要进一步提高安全性，后续可以改成使用 `curl.exe` 或 PowerShell/.NET 请求栈来做 HTTPS-only 版本。

## Git 版本管理

本项目已经把本机隐私文件加入 `.gitignore`。提交前建议先看状态：

```powershell
git status --short
```

不应该提交这些内容：

```text
config.json
secrets/
logs/
*.har
*.mp4
video_frames/
__pycache__/
```

保存一个新版本：

```powershell
git add README.md
git commit -m "Update README"
```

查看版本历史：

```powershell
git log --oneline --decorate -10
```

## 上传到 GitHub

第一次上传时，先在 GitHub 创建一个空仓库。不要勾选自动生成 README、`.gitignore` 或 license。

然后执行：

```powershell
git branch -M main
git remote add origin https://github.com/你的用户名/仓库名.git
git push -u origin main
```

之后每次修改后上传：

```powershell
git status
git add <你改过的文件>
git commit -m "说明这次修改"
git push
```

## 卸载

```powershell
.\uninstall_task.ps1
```
