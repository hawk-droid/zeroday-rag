@echo off
rem Windows launcher: vulnhunter scan <file-or-folder> [options]
rem Uses the "py" launcher if present, otherwise "python".
set "VH_DIR=%~dp0"
where py >nul 2>nul
if %ERRORLEVEL%==0 (
    set "PYTHONPATH=%VH_DIR%;%PYTHONPATH%"
    py -3 -m vulnhunter %*
) else (
    set "PYTHONPATH=%VH_DIR%;%PYTHONPATH%"
    python -m vulnhunter %*
)
