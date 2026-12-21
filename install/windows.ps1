& {
    $ErrorActionPreference = 'Stop'
    # Windows PowerShell 5.1 downloads many times slower while it draws progress.
    $ProgressPreference = 'SilentlyContinue'
    $Repo = if ($env:IPASBASE_LOCAL_AUTH_REPO) { $env:IPASBASE_LOCAL_AUTH_REPO } else { 'iPASBase-Store/ipasbase-local-auth' }
    $Tag = if ($env:IPASBASE_LOCAL_AUTH_TAG) { $env:IPASBASE_LOCAL_AUTH_TAG } else { '' }
    if ($Tag -and ($Tag -notmatch '\A[0-9A-Za-z](?:[0-9A-Za-z._-]*[0-9A-Za-z])?\z' -or $Tag.Contains('..'))) {
        throw "Invalid IPASBASE_LOCAL_AUTH_TAG: $Tag"
    }
    $AddPath = if ([string]::IsNullOrEmpty($env:IPASBASE_LOCAL_AUTH_ADD_PATH)) { '1' } else { $env:IPASBASE_LOCAL_AUTH_ADD_PATH }
    if (@('0', '1') -cnotcontains $AddPath) { throw 'IPASBASE_LOCAL_AUTH_ADD_PATH must be 0 or 1' }
    if ($env:OS -ne 'Windows_NT') { throw 'This installer requires Windows' }
    $Arch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
    # Windows 11 on ARM64 runs the AMD64 build through emulation.
    if ($Arch -notin 'AMD64', 'ARM64') { throw "Unsupported Windows architecture: $Arch (requires AMD64 or ARM64)" }
    $AppDir = if ($env:IPASBASE_LOCAL_AUTH_INSTALL_DIR) { $env:IPASBASE_LOCAL_AUTH_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'iPASBaseLocalAuth' }
    $AppDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($AppDir)
    $Name = 'ipasbase-local-auth'
    $Destination = Join-Path $AppDir "$Name.exe"
    if (Test-Path -LiteralPath $Destination -PathType Container) {
        throw "The executable path is not a file: $Destination"
    }
    $Updating = Test-Path -LiteralPath $Destination
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    $Target = 'windows-amd64'
    $VersionPattern = 'v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?'
    $ReleasesUrl = if ($env:IPASBASE_LOCAL_AUTH_RELEASES_URL) { $env:IPASBASE_LOCAL_AUTH_RELEASES_URL } else { "https://github.com/$Repo/releases" }
    $SumsUrl = if ($Tag) { "$ReleasesUrl/download/$Tag/SHA256SUMS" } else { "$ReleasesUrl/latest/download/SHA256SUMS" }

    $TmpDir = Join-Path ([IO.Path]::GetTempPath()) ("$Name-install-" + [guid]::NewGuid().ToString('N'))
    $Staged = Join-Path $AppDir ("$Name-install-" + [guid]::NewGuid().ToString('N') + '.tmp')
    New-Item -ItemType Directory -Path $TmpDir | Out-Null
    try {
        $Sums = Join-Path $TmpDir 'SHA256SUMS'
        Invoke-WebRequest -UseBasicParsing -Uri $SumsUrl -OutFile $Sums
        $SumsText = [IO.File]::ReadAllText($Sums)
        $Entry = [regex]::Match($SumsText, "(?m)^(?<Hash>[0-9a-f]{64})  (?<Archive>$Name-(?<Tag2>$VersionPattern)-$Target\.zip)`r?$")
        if (-not $Entry.Success) { throw "The release has no archive checksum for $Target" }

        $Archive = $Entry.Groups['Archive'].Value
        $ReleaseTag = if ($Tag) { $Tag } else { $Entry.Groups['Tag2'].Value }
        $Action = if ($Updating) { 'Updating' } else { 'Installing' }
        Write-Host "$Action $ReleaseTag ($Target)"

        $Zip = Join-Path $TmpDir $Archive
        Invoke-WebRequest -UseBasicParsing -Uri "$ReleasesUrl/download/$ReleaseTag/$Archive" -OutFile $Zip
        if ((Get-FileHash -LiteralPath $Zip -Algorithm SHA256).Hash -ne $Entry.Groups['Hash'].Value) {
            throw 'Checksum mismatch; the existing installation was not changed'
        }
        $Extracted = Join-Path $TmpDir 'extracted'
        Expand-Archive -LiteralPath $Zip -DestinationPath $Extracted
        $Executable = Join-Path $Extracted "$Name.exe"
        if (-not (Test-Path -LiteralPath $Executable -PathType Leaf)) { throw "$Archive contains no $Name.exe" }
        [IO.Directory]::CreateDirectory($AppDir) | Out-Null
        Move-Item -LiteralPath $Executable -Destination $Staged
        try {
            if ($Updating) {
                [IO.File]::Replace($Staged, $Destination, [NullString]::Value)
            } else {
                [IO.File]::Move($Staged, $Destination)
            }
        } catch {
            throw "Could not replace $Name.exe. Stop the server and check the installation directory permissions before retrying. $($_.Exception.Message)"
        }

        $AppDirEntry = $AppDir.TrimEnd('\')
        if ($AddPath -ceq '1') {
            # The registry keeps entries such as %USERPROFILE%\bin unexpanded; .NET would expand them.
            $Environment = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
            try {
                $UserPath = $Environment.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
                $Entries = $UserPath -split ';' | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.Trim().Trim('"')).TrimEnd('\') }
                if ($Entries -notcontains $AppDirEntry) {
                    $TrimmedUserPath = $UserPath.TrimEnd(';')
                    $NewPath = if ($TrimmedUserPath) { "$TrimmedUserPath;$AppDir" } else { $AppDir }
                    $Environment.SetValue('Path', $NewPath, 'ExpandString')
                    # .NET broadcasts WM_SETTINGCHANGE after any user variable change, so new terminals see PATH.
                    [Environment]::SetEnvironmentVariable('IPASBASE_LOCAL_AUTH_INSTALLER', $null, 'User')
                }
            } finally {
                $Environment.Close()
            }
            $SessionEntries = $env:Path -split ';' | ForEach-Object { $_.Trim().Trim('"').TrimEnd('\') }
            if ($SessionEntries -notcontains $AppDirEntry) {
                $TrimmedSessionPath = if ($env:Path) { $env:Path.TrimEnd(';') } else { '' }
                $env:Path = if ($TrimmedSessionPath) { "$TrimmedSessionPath;$AppDir" } else { $AppDir }
            }
        }

        $Resolved = Get-Command $Name -ErrorAction SilentlyContinue | Select-Object -First 1
        $OnPath = $Resolved -and ($Resolved.CommandType -eq 'Application') -and ([IO.Path]::GetFullPath($Resolved.Source) -ieq [IO.Path]::GetFullPath($Destination))
        $Run = if ($OnPath) { $Name } else { "& '$($Destination -replace "'", "''")'" }

        $Action = if ($Updating) { 'Updated' } else { 'Installed' }
        Write-Host "${Action}: $Destination"
        if (-not $OnPath -and $Resolved) {
            $Shadow = if ($Resolved.Source) { $Resolved.Source } else { "$($Resolved.CommandType) $($Resolved.Name)" }
            Write-Host "Note: '$Name' resolves to $Shadow earlier in this session."
        }
        Write-Host "Run: $Run"
    } finally {
        Remove-Item -LiteralPath $TmpDir, $Staged -Recurse -Force -ErrorAction SilentlyContinue
    }
}
