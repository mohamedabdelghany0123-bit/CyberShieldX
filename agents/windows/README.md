# Windows agent

The Windows agent is the single file `server/windows-agent.ps1`. It lives next to
`main.py` because the backend serves it at `http://<server>:8000/windows-agent`, so
every Windows target downloads the newest version from the server.

On the Windows target, in PowerShell **as Administrator**:

```powershell
Invoke-WebRequest http://192.168.72.1:8000/windows-agent -OutFile $env:USERPROFILE\windows-agent.ps1 -UseBasicParsing
powershell -ExecutionPolicy Bypass -File $env:USERPROFILE\windows-agent.ps1 -Install
```

It asks for the API key, tests it against the server, then installs a scheduled task
(`CyberShield Agent`, runs as SYSTEM, starts with Windows). `-Uninstall` removes it.
Edit `$Server` and `$TargetIP` at the top of the script if your lab uses other addresses.
