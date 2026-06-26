# DGUT Autoconnect

Windows background tool for automatically connecting to the DGUT campus Wi-Fi
captive portal.

The current configuration targets the Wi-Fi SSID `莞工全光无线` and the portal
host `login.dgut.edu.cn`. It runs locally on the user's computer and stores the
campus password with Windows DPAPI.

## What It Does

1. Checks whether the current Wi-Fi is the configured campus Wi-Fi.
2. If needed, asks Windows to connect the saved Wi-Fi profile.
3. Checks whether the internet is already available.
4. If the network is blocked by the captive portal, discovers the portal URL.
5. Calls `pageInfo`, builds the same encrypted password payload as the portal
   page, and posts `login`.
6. Polls `getOnlineUserInfo`.
7. Runs final connectivity checks and exits with code `0` only after success.

## Files

- `autoconnect.py`: main HTTP authentication script.
- `config.example.json`: safe template for public Git repositories.
- `config.json`: local machine config. Do not commit this file.
- `setup_credentials.ps1`: saves the username and a DPAPI-encrypted password.
- `install_task.ps1`: installs the hidden Windows scheduled task.
- `connect_now.cmd`: manual one-click login attempt.
- `diagnose.cmd` / `diagnose.ps1`: local diagnostics.
- `logs/`: runtime logs. Do not commit this directory.
- `secrets/`: DPAPI password file. Do not commit this directory.

## Setup

Run PowerShell in this folder.

```powershell
.\setup_credentials.ps1
.\install_task.ps1
```

The scheduled task is named `DGUT Autoconnect`. It runs at Windows logon and
then repeats every 3 minutes.

## Manual Run

Run one visible attempt:

```powershell
.\connect_now.cmd
```

Run from PowerShell with verbose logs:

```powershell
.\run_once.ps1 -VerboseLog
```

Dry run without submitting credentials:

```powershell
.\run_once.ps1 -DryRun -VerboseLog
```

## Logs

Main log:

```text
logs\autoconnect.log
```

Failure response snapshots, when enabled:

```text
logs\failures\
```

Logs are designed to avoid writing the password, full `queryString`, full
`userIndex`, cookies, or authorization headers. They still contain local
machine paths, timestamps, SSID, portal host, and network behavior, so logs
should not be uploaded publicly.

## Security Notes

- The password is stored locally with Windows DPAPI and can normally only be
  decrypted by the same Windows user on the same machine.
- `config.json` can contain the campus username. It is intentionally ignored by
  Git.
- `secrets\password.txt` is encrypted, but it is still private local material
  and must not be uploaded.
- HAR files and screen recordings can contain account identifiers, portal
  query strings, MAC/IP-like values, cookies, or visual credentials. They are
  ignored by Git.
- The DGUT portal currently works over HTTP. The password payload is encrypted
  according to the portal's RSA flow, but HTTP itself does not provide TLS
  transport protection. Treat this as a limitation of the campus portal flow.

## Git Version Management

Recommended local workflow:

```powershell
git init
git status
git add .gitignore README.md config.example.json autoconnect.py *.ps1 *.cmd
git status
git commit -m "Initial DGUT autoconnect tool"
```

Before every commit:

```powershell
git status --short
git diff --cached
```

If `config.json`, `secrets/`, `logs/`, `*.har`, `*.mp4`, or `video_frames/`
appears in `git status`, stop and fix `.gitignore` before committing.

Useful daily commands:

```powershell
git status
git diff
git add <file>
git commit -m "Describe the change"
git log --oneline --decorate -10
```

## Upload To GitHub

Create an empty GitHub repository first. Do not add a README/license/gitignore
on GitHub if you already committed them locally.

Then run:

```powershell
git branch -M main
git remote add origin https://github.com/<your-name>/<repo-name>.git
git push -u origin main
```

For later uploads:

```powershell
git status
git add <changed-files>
git commit -m "Describe the change"
git push
```

## Uninstall

```powershell
.\uninstall_task.ps1
```
