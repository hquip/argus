@echo off
rem Starts the console in strict offline mode. Extra arguments go to "argus serve".
setlocal
set "ROOT=%~dp0"

if not defined ARGUS_OSV_DB if exist "%ROOT%offline-osv\osv.db" set "ARGUS_OSV_DB=%ROOT%offline-osv\osv.db"
if not defined ARGUS_DECOMPILER_JAR if exist "%ROOT%tools\cfr\cfr.jar" set "ARGUS_DECOMPILER_JAR=%ROOT%tools\cfr\cfr.jar"
if not defined ARGUS_DATA set "ARGUS_DATA=%ROOT%data"
if not defined ARGUS_WORKSPACE set "ARGUS_WORKSPACE=%ROOT%workspace"

"%ROOT%argus.exe" --airgap serve --allow-path "%ARGUS_WORKSPACE%" %*
