# One-time setup of the backend: creates the virtual environment and installs the packages.
# Run from PowerShell:   .\setup.ps1
Set-Location $PSScriptRoot
python -m venv venv
if ($LASTEXITCODE -ne 0) { throw 'Python was not found. Install Python 3.10 or newer and tick "Add to PATH".' }
& .\venv\Scripts\python.exe -m pip install --upgrade pip
& .\venv\Scripts\python.exe -m pip install -r requirements.txt
Write-Host 'Done. Start the server with:  .\start-server.ps1'
