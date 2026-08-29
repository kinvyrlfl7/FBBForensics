@echo off
set "QT_DIR=%~1"
set "THIRD_PARTY=%~2"
set "OUT_DIR=%~3"
set "CONFIG=%~4"

if not exist "%OUT_DIR%" mkdir "%OUT_DIR%"
if /I "%CONFIG%"=="Debug" (
  if exist "%QT_DIR%\bin\Qt6Cored.dll" copy /Y "%QT_DIR%\bin\Qt6Cored.dll" "%OUT_DIR%" >nul
  if exist "%QT_DIR%\bin\Qt6Sqld.dll" copy /Y "%QT_DIR%\bin\Qt6Sqld.dll" "%OUT_DIR%" >nul
  if not exist "%OUT_DIR%\sqldrivers" mkdir "%OUT_DIR%\sqldrivers"
  if exist "%QT_DIR%\plugins\sqldrivers\qsqlited.dll" copy /Y "%QT_DIR%\plugins\sqldrivers\qsqlited.dll" "%OUT_DIR%\sqldrivers\" >nul
  if exist "%THIRD_PARTY%\sleuthkit\win32\x64\Debug_NoLibs\zlibd.dll" copy /Y "%THIRD_PARTY%\sleuthkit\win32\x64\Debug_NoLibs\zlibd.dll" "%OUT_DIR%" >nul
) else (
  if exist "%QT_DIR%\bin\Qt6Core.dll" copy /Y "%QT_DIR%\bin\Qt6Core.dll" "%OUT_DIR%" >nul
  if exist "%QT_DIR%\bin\Qt6Sql.dll" copy /Y "%QT_DIR%\bin\Qt6Sql.dll" "%OUT_DIR%" >nul
  if not exist "%OUT_DIR%\sqldrivers" mkdir "%OUT_DIR%\sqldrivers"
  if exist "%QT_DIR%\plugins\sqldrivers\qsqlite.dll" copy /Y "%QT_DIR%\plugins\sqldrivers\qsqlite.dll" "%OUT_DIR%\sqldrivers\" >nul
  if exist "%THIRD_PARTY%\sleuthkit\win32\x64\Release_NoLibs\zlib.dll" copy /Y "%THIRD_PARTY%\sleuthkit\win32\x64\Release_NoLibs\zlib.dll" "%OUT_DIR%" >nul
)

if exist "%THIRD_PARTY%\sleuthkit\win32\packages\sleuthkit-libewf.20130416.0.0\build\native\msvscpp\x64\Release\libewf.dll" copy /Y "%THIRD_PARTY%\sleuthkit\win32\packages\sleuthkit-libewf.20130416.0.0\build\native\msvscpp\x64\Release\libewf.dll" "%OUT_DIR%" >nul
if exist "%THIRD_PARTY%\sleuthkit\win32\packages\sleuthkit-libewf.20130416.0.0\build\native\msvscpp\x64\Release\zlib.dll" copy /Y "%THIRD_PARTY%\sleuthkit\win32\packages\sleuthkit-libewf.20130416.0.0\build\native\msvscpp\x64\Release\zlib.dll" "%OUT_DIR%" >nul
exit /b 0
