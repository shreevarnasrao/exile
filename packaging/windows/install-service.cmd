@echo off
rem Portable installer for the Lockdown service (nothing else is installed by it).
rem Right-click this file and choose "Run as administrator", or run it from an
rem administrator console from the folder that holds the three exes.

net session >nul 2>&1
if errorlevel 1 (
  echo This script needs administrator rights.
  echo Right-click install-service.cmd and choose "Run as administrator".
  echo Nothing was installed.
  exit /b 1
)

echo Installing the Lockdown service...
echo Lockdown must run from C:\Program Files\Lockdown: copy the three files there first.
"%~dp0lockdownd.exe" install
if errorlevel 1 (
  echo The Lockdown service install failed. See the message above.
  echo Nothing besides the service itself was installed.
  exit /b 1
)

echo The Lockdown service is installed and running.
echo To start the hidden app at every login, add a Run entry for
echo   lockdown.exe --background
echo yourself, or use the setup installer instead of this portable script.
exit /b 0
