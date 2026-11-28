$ErrorActionPreference = 'Stop'
. 'C:\Program Files\Microsoft Visual Studio\18\Community\Common7\Tools\Launch-VsDevShell.ps1' -Arch amd64 -HostArch amd64 | Out-Null
$env:VCPKG_ROOT = Join-Path $PSScriptRoot '.tools\vcpkg'
$env:PATH = 'C:\Program Files\Microsoft Visual Studio\18\Community\Common7\IDE\CommonExtensions\Microsoft\CMake\Ninja;' + $env:PATH
$cmake = 'C:\Program Files\Microsoft Visual Studio\18\Community\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe'
& $cmake --preset win32-msvc
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& $cmake --build --preset win32-msvc-dbg
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& $cmake --build --preset win32-msvc-dbg --target spectre_core_tests spectre_model_tests
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& 'C:\Program Files\Microsoft Visual Studio\18\Community\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\ctest.exe' --test-dir (Join-Path $PSScriptRoot 'build\msvc') -C Debug --output-on-failure
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
