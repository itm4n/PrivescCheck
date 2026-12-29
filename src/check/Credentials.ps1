function Invoke-WinLogonCredentialCheck {
    <#
    .SYNOPSIS
    Checks credentials stored in the Winlogon registry key

    Author: @itm4n, @nurfed1
    License: BSD 3-Clause

    .DESCRIPTION
    Windows has a registry setting to enable automatic logon. You can set a username and a password in order to automatically initiate a user session on system startup. The password is stored in clear text so it's easy to extract it. This function returns a set of credentials only if the password field is not empty.

    .PARAMETER Remote
    Set this flag if you want to search for GPP files in the SYSVOL share of your primary Domain Controller (request from Issue #19).

    .EXAMPLE
    PS C:\> Invoke-WinLogonCredentialCheck

    Domain Username  Password
    ------ --------  --------
           lab-admin

    .LINK
    https://support.microsoft.com/en-us/help/324737/how-to-turn-on-automatic-logon-in-windows
    https://github.com/itm4n/PrivescCheck/issues/19
    #>

    [CmdletBinding()]
    param(
        [UInt32] $BaseSeverity
    )

    process {
        $SummaryList = @()
        $AllResults = @()
        $RegKey = "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
        $RegItem = Get-ItemProperty -Path "registry::$($RegKey)" -ErrorAction SilentlyContinue

        if (-not [String]::IsNullOrEmpty($RegItem.DefaultPassword)) {
            $Result = New-Object -TypeName PSObject
            $Result | Add-Member -MemberType "NoteProperty" -Name "Domain" -Value $RegItem.DefaultDomainName
            $Result | Add-Member -MemberType "NoteProperty" -Name "Username" -Value $RegItem.DefaultUserName
            $Result | Add-Member -MemberType "NoteProperty" -Name "Password" -Value $RegItem.DefaultPassword
            $AllResults += $Result
        }

        if (-not [String]::IsNullOrEmpty($RegItem.AltDefaultPassword)) {
            $Result = New-Object -TypeName PSObject
            $Result | Add-Member -MemberType "NoteProperty" -Name "Domain" -Value $RegItem.AltDefaultDomainName
            $Result | Add-Member -MemberType "NoteProperty" -Name "Username" -Value $RegItem.AltDefaultUserName
            $Result | Add-Member -MemberType "NoteProperty" -Name "Password" -Value $RegItem.AltDefaultPassword
            $AllResults += $Result
        }

        if ($AllResults) {
            $SummaryList += "Credentials were found in the Winlogon registry key."
        }
        else {
            $SummaryList += "No credentials were found in the Winlogon registry key."
        }

        $CheckResult = New-Object -TypeName PSObject
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Result" -Value $AllResults
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Severity" -Value $(if ($AllResults) { $BaseSeverity } else { $script:SeverityLevel::None })
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Summary" -Value ($SummaryList -join " ")
        $CheckResult
    }
}

function Invoke-CredentialMasterKeyCheck {
    <#
    .SYNOPSIS
    Get information about the current user's master keys.

    Author: @itm4n
    License: BSD 3-Clause

    .DESCRIPTION
    This cmdlet enumerates Windows master key files (DPAPI) stored in the current user's folder.

    .EXAMPLE
    PS C:\> Invoke-CredentialMasterKeyCheck

    FullName       : C:\Users\Admin\AppData\Roaming\Microsoft\Protect\S-1-5-21-2452670728-2894995751-1045154116-1001\22ad4fd9-40ea-4306-9ff8-7c7e1779133c
    Id             : 22ad4fd9-40ea-4306-9ff8-7c7e1779133c
    LastAccessTime : 2025-08-19 - 15:10:52
    LastWriteTime  : 2025-03-12 - 14:11:58

    ...

    .NOTES
    This check is direct port of the equivalent check implemented in WinPEAS.

    .LINK
    https://github.com/peass-ng/PEASS-ng/blob/master/winPEAS/winPEASexe/winPEAS/KnownFileCreds/KnownFileCredsInfo.cs
    #>

    [CmdletBinding()]
    param (
        [UInt32] $BaseSeverity
    )

    begin {
        $MasterKeyFolderBasePaths = @(
            $(Join-Path -Path $env:LOCALAPPDATA -ChildPath "Microsoft\Protect"),
            $(Join-Path -Path $env:APPDATA -ChildPath "Microsoft\Protect")
        )
    }

    process {

        $Results = @()
        foreach ($MasterKeyFolderBasePath in $MasterKeyFolderBasePaths) {

            $MasterKeyFolders = Get-ChildItem -Force -Path $MasterKeyFolderBasePath -ErrorAction SilentlyContinue

            foreach ($MasterKeyFolder in $MasterKeyFolders) {

                $MasterKeyFolderFiles = Get-ChildItem -Force -Path $MasterKeyFolder.FullName

                foreach ($MasterKeyFolderFile in $MasterKeyFolderFiles) {

                    try {
                        $FileNameGuid = [Guid] $MasterKeyFolderFile.Name

                        $Result = New-Object -TypeName PSObject
                        $Result | Add-Member -MemberType "NoteProperty" -Name "FullName" -Value $MasterKeyFolderFile.FullName
                        $Result | Add-Member -MemberType "NoteProperty" -Name "Id" -Value $FileNameGuid
                        $Result | Add-Member -MemberType "NoteProperty" -Name "LastAccessTime" -Value $(Convert-DateToString -Date $MasterKeyFolderFile.LastAccessTime -IncludeTime)
                        $Result | Add-Member -MemberType "NoteProperty" -Name "LastWriteTime" -Value $(Convert-DateToString -Date $MasterKeyFolderFile.LastWriteTime -IncludeTime)
                        $Results += $Result
                    }
                    catch {
                        continue
                    }
                }
            }
        }

        $Result = New-Object -TypeName PSObject
        $Result | Add-Member -MemberType "NoteProperty" -Name "Result" -Value $Results
        $Result | Add-Member -MemberType "NoteProperty" -Name "Severity" -Value $(if ($Results) { $BaseSeverity } else { $script:SeverityLevel::None })
        $Result
    }
}

function Invoke-CredentialFileCheck {
    <#
    .SYNOPSIS
    List the Credential files that are stored in the current user AppData folder.

    Author: @itm4n
    License: BSD 3-Clause

    .DESCRIPTION
    This cmdlet enumerates Windows credential files (DPAPI) stored in the current user's folder.

    .EXAMPLE
    PS C:\> Invoke-CredentialFileCheck

    ...

    FullName          : C:\Users\Admin\AppData\Local\Microsoft\Credentials\DFBE70A7E5CC19A398EBF1B96859CE5D
    DescriptionLength : 48
    Description       : Local Credential Data
    MasterKey         : 59295359-b4f0-4485-8905-6937ec813891
    LastAccessTime    : 19/08/2025 14:37:36
    LastWriteTime     : 29/07/2025 16:18:33
    Size              : 11136

    FullName          : C:\Users\Admin\AppData\Roaming\Microsoft\Credentials\E1F5FC2753A2BE3CC4AFD4D34FBA53AA
    DescriptionLength : 58
    Description       : Enterprise Credential Data
    MasterKey         : 59295359-b4f0-4485-8905-6937ec813891
    LastAccessTime    : 19/08/2025 14:37:36
    LastWriteTime     : 17/06/2025 10:53:23
    Size              : 458

    ...

    .NOTES
    The previous version of this check simply listed credential files without any kind of useful information. This new version is a direct port of the equivalent check implemented in WinPEAS, which itself was inspired by Mimikatz.

    .LINK
    https://github.com/peass-ng/PEASS-ng/blob/master/winPEAS/winPEASexe/winPEAS/KnownFileCreds/KnownFileCredsInfo.cs
    #>

    [CmdletBinding()]
    param (
        [UInt32] $BaseSeverity
    )

    begin {
        $CredentialFolderPaths = @(
            $(Join-Path -Path $env:LOCALAPPDATA -ChildPath "Microsoft\Credentials"),
            $(Join-Path -Path $env:APPDATA -ChildPath "Microsoft\Credentials")
        )
    }

    process {

        $Results = @()
        foreach ($CredentialFolderPath in $CredentialFolderPaths) {

            $CredentialFiles = Get-ChildItem -Force -Path $CredentialFolderPath -ErrorAction SilentlyContinue

            foreach ($CredentialFile in $CredentialFiles) {

                if ($CredentialFile.Length -lt (64)) {
                    continue
                }

                $CredentialFileBytes = [System.IO.File]::ReadAllBytes($CredentialFile.FullName)
                $GuidMasterKeyBytes = New-Object Byte[] (16)
                [Array]::Copy($CredentialFileBytes, 36, $GuidMasterKeyBytes, 0, 16)
                $GuidMasterKey = [Guid] $GuidMasterKeyBytes

                $StringLengthBytes = New-Object Byte[] (4)
                [Array]::Copy($CredentialFileBytes, 56, $StringLengthBytes, 0, 4)
                $DescriptionLength = [System.BitConverter]::ToInt32($StringLengthBytes, 0)

                $DescriptionBytes = New-Object Byte[] ($DescriptionLength)
                [Array]::Copy($CredentialFileBytes, 60, $DescriptionBytes, 0, $DescriptionLength - 4)
                $Description = [System.Text.Encoding]::Unicode.GetString($DescriptionBytes)

                $Result = New-Object -TypeName PSObject
                $Result | Add-Member -MemberType "NoteProperty" -Name "FullName" -Value $CredentialFile.FullName
                $Result | Add-Member -MemberType "NoteProperty" -Name "Description" -Value $Description.Trim([char]0)
                $Result | Add-Member -MemberType "NoteProperty" -Name "MasterKey" -Value $GuidMasterKey
                $Result | Add-Member -MemberType "NoteProperty" -Name "LastAccessTime" -Value $(Convert-DateToString -Date $CredentialFile.LastAccessTime -IncludeTime)
                $Result | Add-Member -MemberType "NoteProperty" -Name "LastWriteTime" -Value $(Convert-DateToString -Date $CredentialFile.LastWriteTime -IncludeTime)
                $Result | Add-Member -MemberType "NoteProperty" -Name "Size" -Value $CredentialFile.Length
                $Results += $Result
            }
        }

        $Result = New-Object -TypeName PSObject
        $Result | Add-Member -MemberType "NoteProperty" -Name "Result" -Value $Results
        $Result | Add-Member -MemberType "NoteProperty" -Name "Severity" -Value $(if ($Results) { $BaseSeverity } else { $script:SeverityLevel::None })
        $Result
    }
}

function Invoke-CredentialCheck {
    <#
    .SYNOPSIS
    Enumerates the credentials saved in the Credential Manager.

    Author: @itm4n
    License: BSD 3-Clause

    .DESCRIPTION
    Credentials saved in the Credential Manager can be extracted by invoking the Win32 CredEnumerate function. This function returns a pointer to an array of PCREDENTIAL pointers. Therefore we can iterate this array to access each CREDENTIAL structure individually. Depending on the type of credential, the CredentialBlob member either contains the cleartext password or a blob which we cannot decode (because it's application specific). For each structure, a custom PS object is returned. The output should be quite similar to the output generated by the command vault::cred in M*m*k*tz (don't want to trigger AMSI with this keyword :P).

    .EXAMPLE
    PS C:\> Invoke-CredentialItemCheck

    TargetName : LegacyGeneric:target=https://github.com/
    UserName   : user@example.com
    Comment    :
    Type       : Generic
    Persist    : LocalMachine
    Flags      : 0
    Credential : ***

    #>

    [CmdletBinding()]
    param(
        [UInt32] $BaseSeverity
    )

    $Results = Get-CredentialItem -Filtered

    $Result = New-Object -TypeName PSObject
    $Result | Add-Member -MemberType "NoteProperty" -Name "Result" -Value $Results
    $Result | Add-Member -MemberType "NoteProperty" -Name "Severity" -Value $(if ($Results) { $BaseSeverity } else { $script:SeverityLevel::None })
    $Result
}

function Invoke-VaultCheck {
    <#
    .SYNOPSIS
    Enumerates web credentials saved in the Credential Manager.

    Author: @itm4n
    License: BSD 3-Clause

    .DESCRIPTION
    Had to remove description because of...

    .EXAMPLE
    PS C:\> Invoke-VaultListCredentialCheck

    Type        : Web Credentials
    TargetName  : https://github.com/
    UserName    : foo123@example.com
    Credential  : foo123
    LastWritten : 01/01/1970 13:37:00

    #>

    [CmdletBinding()]
    param(
        [UInt32] $BaseSeverity
    )

    $Results = Get-VaultItem -Filtered

    $Result = New-Object -TypeName PSObject
    $Result | Add-Member -MemberType "NoteProperty" -Name "Result" -Value $Results
    $Result | Add-Member -MemberType "NoteProperty" -Name "Severity" -Value $(if ($Results) { $BaseSeverity } else { $script:SeverityLevel::None })
    $Result
}

function Invoke-GPPCredentialCheck {
    <#
    .SYNOPSIS
    Lists Group Policy Preferences (GPP) containing a non-empty "cpassword" field

    Author: @itm4n
    Credit: @obscuresec, @harmj0y
    License: BSD 3-Clause

    .DESCRIPTION
    Before KB2928120 (see MS14-025), some Group Policy Preferences could be configured with a custom account. This feature was mainly used to deploy a custom local administrator account on a group of machines. There were two problems with this approach though. First, since the Group Policy Objects are stored as XML files in SYSVOL, any domain user can read them. The second problem is that the password set in these GPPs is AES256-encrypted with a default key, which is publicly documented. This means that any authenticated user could potentially access very sensitive data and elevate their privileges on their machine or even the domain.

    This function will check whether any locally cached GPP file contains a non-empty "cpassword" field. If so, it will decrypt it and return a custom PS object containing some information about the GPP along with the location of the file.

    .PARAMETER Remote
    Set this flag if you want to search for GPP files in the SYSVOL share of your primary Domain Controller. Initially, I wanted to do only local checks but this was a special request from @mpgn_x64 so I couldn't say no :P.

    .EXAMPLE
    PS C:\> Invoke-GPPCredentialCheck
    ...
    Type     : User/Group
    UserName : LocalAdmin
    Password : ***
    Content  : Description: Super secure local admin account
    Changed  : 2020-02-09 12:09:59
    FilePath : C:\ProgramData\Microsoft\Group Policy\History\{8B95814A-23A2-4FB7-8BBA-53745EA1F11C}\Machine\Preferences\Groups\Groups.xml

    .LINK
    https://github.com/PowerShellMafia/PowerSploit/blob/master/Privesc/PowerUp.ps1
    https://adsecurity.org/?p=2288
    https://docs.microsoft.com/en-us/security-updates/securitybulletins/2014/ms14-025
    https://support.microsoft.com/en-us/help/2962486/ms14-025-vulnerability-in-group-policy-preferences-could-allow-elevati
    #>

    [CmdletBinding()]
    param(
        [UInt32] $BaseSeverity
    )

    begin {
        try { Add-Type -Assembly System.Security } catch { Write-Warning "Failed to load assembly: System.Security" }
        try { Add-Type -Assembly System.Core } catch { Write-Warning "Failed to load assembly: System.Core" }

        function Get-DecryptedPassword {
            [CmdletBinding()]
            param(
                [string] $Cpass
            )

            if (-not [string]::IsNullOrEmpty($Cpass)) {

                $Mod = $Cpass.Length % 4
                if ($Mod -gt 0) {
                    $Cpass += "=" * (4 - $Mod)
                }

                $Base64Decoded = [Convert]::FromBase64String($Cpass)

                try {

                    $AesObject = New-Object System.Security.Cryptography.AesCryptoServiceProvider
                    [byte[]] $AesKey = @(0x4e, 0x99, 0x06, 0xe8, 0xfc, 0xb6, 0x6c, 0xc9, 0xfa, 0xf4, 0x93, 0x10, 0x62, 0x0f, 0xfe, 0xe8, 0xf4, 0x96, 0xe8, 0x06, 0xcc, 0x05, 0x79, 0x90, 0x20, 0x9b, 0x09, 0xa4, 0x33, 0xb6, 0x6c, 0x1b)

                    $AesIV = New-Object Byte[]($AesObject.IV.Length)
                    $AesObject.IV = $AesIV
                    $AesObject.Key = $AesKey
                    $DecryptorObject = $AesObject.CreateDecryptor()
                    [byte[]] $OutBlock = $DecryptorObject.TransformFinalBlock($Base64Decoded, 0, $Base64Decoded.length)

                    [System.Text.UnicodeEncoding]::Unicode.GetString($OutBlock)

                }
                catch [Exception] {
                    Write-Verbose $_.Exception.Message
                }
            }
        }
    }

    process {
        $SummaryList = @()
        $AllResults = @()
        $GppPath = $Env:ALLUSERSPROFILE

        if ($GppPath -notmatch "ProgramData") {
            $GppPath = Join-Path -Path $GppPath -ChildPath "Application Data"
        }
        else {
            $GppPath = Join-Path -Path $GppPath -ChildPath "Microsoft\Group Policy"
        }

        if (Test-Path -Path $GppPath -ErrorAction SilentlyContinue) {

            $CachedGPPFiles = Get-ChildItem -Path $GppPath -Recurse -Include 'Groups.xml', 'Services.xml', 'ScheduledTasks.xml', 'DataSources.xml', 'Drives.xml', 'Printers.xml' -Force -ErrorAction SilentlyContinue

            foreach ($File in $CachedGPPFiles) {

                $FileFullPath = $File.FullName
                Write-Verbose $FileFullPath

                try {
                    [xml] $XmlFile = Get-Content -Path $FileFullPath -ErrorAction SilentlyContinue
                }
                catch [Exception] {
                    Write-Verbose $_.Exception.Message
                }

                if ($null -eq $XmlFile) {
                    continue
                }

                $XmlFile.GetElementsByTagName("Properties") | ForEach-Object {

                    $Properties = $_
                    $Cpassword = ""

                    switch ($File.BaseName) {

                        "Groups" {
                            $Type = "User/Group"
                            $UserName = $Properties.userName
                            $Cpassword = $Properties.cpassword
                            $Content = "Description: $($Properties.description)"
                        }

                        "ScheduledTasks" {
                            $Type = "Scheduled Task"
                            $UserName = $Properties.runAs
                            $Cpassword = $Properties.cpassword
                            $Content = "App: $($Properties.appName) $($Properties.args)"
                        }

                        "DataSources" {
                            $Type = "Data Source"
                            $UserName = $Properties.username
                            $Cpassword = $Properties.cpassword
                            $Content = "DSN: $($Properties.dsn)"
                        }

                        "Drives" {
                            $Type = "Mapped Drive"
                            $UserName = $Properties.userName
                            $Cpassword = $Properties.cpassword
                            $Content = "Path: $($Properties.path)"
                        }

                        "Services" {
                            $Type = "Service"
                            $UserName = $Properties.accountName
                            $Cpassword = $Properties.cpassword
                            $Content = "Name: $($Properties.serviceName)"
                        }

                        "Printers" {
                            $Type = "Printer"
                            $UserName = $Properties.username
                            $Cpassword = $Properties.cpassword
                            $Content = "Path: $($Properties.path)"
                        }
                    }

                    if (-not [String]::IsNullOrEmpty($Cpassword)) {
                        $Result = New-Object -TypeName PSObject
                        $Result | Add-Member -MemberType "NoteProperty" -Name "Type" -Value $Type
                        $Result | Add-Member -MemberType "NoteProperty" -Name "UserName" -Value $UserName
                        $Result | Add-Member -MemberType "NoteProperty" -Name "Password" -Value $(Get-DecryptedPassword -Cpass $Cpassword)
                        $Result | Add-Member -MemberType "NoteProperty" -Name "Content" -Value $Content
                        $Result | Add-Member -MemberType "NoteProperty" -Name "Changed" -Value $Properties.ParentNode.changed
                        $Result | Add-Member -MemberType "NoteProperty" -Name "FilePath" -Value $FileFullPath
                        $AllResults += $Result
                    }
                }
            }
        }

        if ($AllResults) {
            $SummaryList += "Cached Group Policy Preference credentials were found on this computer."
        }
        else {
            $SummaryList += "No cached Group Policy Preference credentials were found on this computer."
        }

        $CheckResult = New-Object -TypeName PSObject
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Result" -Value $AllResults
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Severity" -Value $(if ($AllResults) { $BaseSeverity } else { $script:SeverityLevel::None })
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Summary" -Value ($SummaryList -join " ")
        $CheckResult
    }
}

function Invoke-PowerShellHistoryCredentialCheck {
    <#
    .SYNOPSIS
    Searches for interesting keywords in the PowerShell history of the current user.

    .DESCRIPTION
    PowerShell commands are saved in a file (ConsoleHost_history.txt), in a subdirectory of the current user's AppData folder. This script extracts the content of this file and also checks whether it contains some keywords such as "password".

    .EXAMPLE
    PS C:\> Invoke-PowerShellHistoryCredentialCheck

    Path          : C:\Users\lab-user\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt
    CreationTime  : 11/11/2019 11:01:55
    LastWriteTime : 04/10/2020 22:40:30
    Lines         : 634
    Matches       : 12
    #>

    [CmdletBinding()]
    param(
        [UInt32] $BaseSeverity
    )

    $HistoryFilePath = "$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
    $HistoryFileContent = Get-Content -Path $HistoryFilePath -ErrorAction SilentlyContinue -ErrorVariable ErrorGetContent

    $Results = @()
    if (-not $ErrorGetContent) {

        $HistoryCount = $HistoryFileContent.Count
        $AllMatches = $HistoryFileContent | Select-String -Pattern $script:GlobalConstant.KeywordsOfInterest -AllMatches
        $AllMatchesCount = $AllMatches.Count
        $FileItem = Get-Item -Path $HistoryFilePath

        $Item = New-Object -TypeName PSObject
        $Item | Add-Member -MemberType "NoteProperty" -Name "Path" -Value $HistoryFilePath
        $Item | Add-Member -MemberType "NoteProperty" -Name "CreationTime" -Value $FileItem.CreationTime
        $Item | Add-Member -MemberType "NoteProperty" -Name "LastWriteTime" -Value $FileItem.LastWriteTime
        $Item | Add-Member -MemberType "NoteProperty" -Name "Lines" -Value $HistoryCount
        $Item | Add-Member -MemberType "NoteProperty" -Name "Matches" -Value $AllMatchesCount
        $Results += $Item
    }

    $Result = New-Object -TypeName PSObject
    $Result | Add-Member -MemberType "NoteProperty" -Name "Result" -Value $Results
    $Result | Add-Member -MemberType "NoteProperty" -Name "Severity" -Value $(if ($Results) { $BaseSeverity } else { $script:SeverityLevel::None })
    $Result
}

function Invoke-HiveFilePermissionCheck {
    <#
    .SYNOPSIS
    Check for read access on hive files.

    Author: @itm4n
    License: BSD 3-Clause

    .DESCRIPTION
    This cmdlet constructs a list of hive file paths, on the active filesystem, and in shadow copies, and checks whether the current use has read access. This vulnerability was initially referenced as CVE-2021-36934, also known as "HiveNightmare".

    .EXAMPLE
    PS C:\> Invoke-HiveFilePermissionCheck

    Path              : C:\Windows\System32\config\SAM
    IdentityReference : BUILTIN\Users
    Permissions       : ReadData, ReadExtendedAttributes, Execute, ReadAttributes, ReadControl, Synchronize

    Path              : C:\Windows\System32\config\SYSTEM
    IdentityReference : BUILTIN\Users
    Permissions       : ReadData, ReadExtendedAttributes, Execute, ReadAttributes, ReadControl, Synchronize

    Path              : C:\Windows\System32\config\SECURITY
    IdentityReference : BUILTIN\Users
    Permissions       : ReadData, ReadExtendedAttributes, Execute, ReadAttributes, ReadControl, Synchronize

    Path              : \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\Windows\System32\config\SAM
    IdentityReference : BUILTIN\Users
    Permissions      : ReadData, ReadExtendedAttributes, Execute, ReadAttributes, ReadControl, Synchronize

    Path              : \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\Windows\System32\config\SECURITY
    IdentityReference : BUILTIN\Users
    Permissions      : ReadData, ReadExtendedAttributes, Execute, ReadAttributes, ReadControl, Synchronize

    Path              : \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\Windows\System32\config\SYSTEM
    IdentityReference : BUILTIN\Users
    Permissions      : ReadData, ReadExtendedAttributes, Execute, ReadAttributes, ReadControl, Synchronize
    #>

    [CmdletBinding()]
    param (
        [UInt32] $BaseSeverity
    )

    begin {
        $HiveFilePaths = @()
        $HiveFileNames = @("SAM", "SYSTEM", "SECURITY", "SOFTWARE")
        $SubFolderPaths = @("repair", "System32\config", "System32\config\RegBack")
        $ShadowCopies = Get-VolumeShadowCopyInformation
        $FsRedirectionValue = Disable-Wow64FileSystemRedirection
    }

    process {
        $SummaryList = @()
        $AllResults = @()
        $BasePaths = @($env:SystemRoot)
        $ShadowCopies | ForEach-Object { $BasePaths += Join-Path -Path $_.Path -ChildPath "Windows" }

        foreach ($BasePath in $BasePaths) {
            foreach ($SubFolderPath in $SubFolderPaths) {
                foreach ($HiveFileName in $HiveFileNames) {
                    $HiveFilePath = Join-Path -Path $BasePath -ChildPath $SubFolderPath
                    $HiveFilePath = Join-Path -Path $HiveFilePath -ChildPath $HiveFileName
                    $HiveFilePaths += $HiveFilePath
                }
            }
        }

        foreach ($HiveFilePath in $HiveFilePaths) {

            Get-ObjectAccessRight -Name $HiveFilePath -Type File -AccessRights @($script:FileAccessRight::ReadData) -ErrorAction SilentlyContinue | ForEach-Object {
                $Result = New-Object -TypeName PSObject
                $Result | Add-Member -MemberType "NoteProperty" -Name "Path" -Value $_.ModifiablePath
                $Result | Add-Member -MemberType "NoteProperty" -Name "IdentityReference" -Value $_.IdentityReference
                $Result | Add-Member -MemberType "NoteProperty" -Name "Permissions" -Value ($_.Permissions -join ", ")
                $AllResults += $Result
            }
        }

        if ($AllResults) {
            $SummaryList += "The current user appears to have read access on a registry hive file. Although the system's hive files are locked, they might be accessible if a volume shadow copy exists."
        }
        else {
            $SummaryList += "The current user does not appear to have read access on registry hive files."
        }

        $CheckResult = New-Object -TypeName PSObject
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Result" -Value $AllResults
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Severity" -Value $(if ($AllResults) { $BaseSeverity } else { $script:SeverityLevel::None })
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Summary" -Value ($SummaryList -join " ")
        $CheckResult
    }

    end {
        Restore-Wow64FileSystemRedirection -OldValue $FsRedirectionValue
    }
}

function Invoke-UnattendFileCredentialCheck {
    <#
    .SYNOPSIS
    Enumerates Unattend files and extracts credentials

    Author: @itm4n
    License: BSD 3-Clause

    .DESCRIPTION
    Searches common locations for "Unattend.xml" files. When a file is found, it calls the custom "Get-UnattendSensitiveData" function to extract credentials from it. Note: credentials are only returned if the password is not empty and not equal to "*SENSITIVE*DATA*DELETED*".

    .EXAMPLE
    PS C:\> Invoke-UnattendFileCredentialCheck | fl

    Type     : LocalAccount
    Domain   : N/A
    Username : John
    Password : Password1
    File     : C:\WINDOWS\Panther\Unattend.xml
    #>

    [CmdletBinding()]
    param(
        [UInt32] $BaseSeverity
    )

    begin {
        $FsRedirectionValue = Disable-Wow64FileSystemRedirection
    }

    process {
        $SummaryList = @()
        $AllResults = @()
        $UnattendFileCount = 0

        $ArrayOfPaths = [string[]] @(
            (Join-Path -Path $env:windir -ChildPath "Panther\Unattended.xml"),
            (Join-Path -Path $env:windir -ChildPath "Panther\Unattend.xml"),
            (Join-Path -Path $env:windir -ChildPath "Panther\Unattend\Unattended.xml"),
            (Join-Path -Path $env:windir -ChildPath "Panther\Unattend\Unattend.xml"),
            (Join-Path -Path $env:windir -ChildPath "System32\Sysprep\Unattend.xml"),
            (Join-Path -Path $env:windir -ChildPath "System32\Sysprep\Panther\Unattend.xml")
        )

        foreach ($Path in $ArrayOfPaths) {

            if (Test-Path -Path $Path -ErrorAction SilentlyContinue) {

                Write-Verbose "Found file: $Path"
                $UnattendFileCount += 1

                $Result = Get-UnattendSensitiveData -Path $Path
                if ($Result) {
                    $Result | Add-Member -MemberType "NoteProperty" -Name "File" -Value $Path
                    $AllResults += $Result
                }
            }
        }

        if ($UnattendFileCount -gt 0) {
            $SummaryList += "A total of $($UnattendFileCount) unattended installation file(s) were found."
            if ($AllResults) {
                $SummaryList += "A total of $($AllResults.Count) credentials were found."
            }
            else {
                $SummaryList += "None of them appears to contain credentials."
            }
        }
        else {
            $SummaryList += "No unattended installation file was found."
        }

        $CheckResult = New-Object -TypeName PSObject
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Result" -Value $AllResults
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Severity" -Value $(if ($AllResults) { $BaseSeverity } else { $script:SeverityLevel::None })
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Summary" -Value ($SummaryList -join " ")
        $CheckResult
    }

    end {
        Restore-Wow64FileSystemRedirection -OldValue $FsRedirectionValue
    }
}

function Invoke-SccmNaaCredentialCheck {
    <#
    .SYNOPSIS
    Check whether SCCM Network Access Account credentials are stored in the WMI database, within the CIM repository.

    Author: @itm4n
    License: BSD 3-Clause

    .DESCRIPTION
    The cmdlet simply invokes the Get-SccmNetworkAccessAccountCredential command to get a list of locally stored SCCM NAA credentials.
    #>

    [CmdletBinding()]
    param(
        [UInt32] $BaseSeverity
    )

    process {
        $SummaryList = @()

        $Results = Get-SccmNetworkAccessAccountCredential | Sort-Object -Property NetworkAccessUsername, NetworkAccessPassword -Unique

        if ($Results) {
            $SummaryList += "Cached SCCM NAA credentials were found on this system. Administrator or SYSTEM privileges are required to decrypt them and determine whether they are empty or contain actual username and password."
        }
        else {
            $SummaryList += "No cached SCCM NAA credentials were found on this system."
        }

        $CheckResult = New-Object -TypeName PSObject
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Result" -Value $Results
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Severity" -Value $(if ($Results) { $BaseSeverity } else { $script:SeverityLevel::None })
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Summary" -Value ($SummaryList -join " ")
        $CheckResult
    }
}

function Invoke-SccmCacheFolderCredentialCheck {
    <#
    .SYNOPSIS
    Check for potentially hard coded credentials in files within the SCCM cache folders.

    Author: @itm4n
    License: BSD 3-Clause

    .DESCRIPTION
    This cmdlet simply invokes the Get-SccmCacheFileCredential command to get a list of files that potentially contain hard coded credentials.
    #>

    [CmdletBinding()]
    param(
        [UInt32] $BaseSeverity
    )

    process {
        $SummaryList = @()
        $AllResults = [object[]] (Get-SccmCacheFileCredential)

        if ($AllResults) {
            $SummaryList += "A total of $($AllResults.Count) potential credentials were found within SCCM cached files. Further manual analysis is required."
        }
        else {
            $SummaryList += "No SCCM cache file exists, or no potential credentials were found."
        }

        $CheckResult = New-Object -TypeName PSObject
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Result" -Value $AllResults
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Severity" -Value $(if ($AllResults) { $BaseSeverity } else { $script:SeverityLevel::None })
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Summary" -Value ($SummaryList -join " ")
        $CheckResult
    }
}

function Invoke-SmaAgentConnectivityCredentialCheck {
    <#
    .SYNOPSIS
    Check for Symantec Account Connectivity Credentials (ACCs).

    Author: @itm4n
    License: BSD 3-Clause

    .DESCRIPTION
    This cmdlet simply invokes the Get-SymantecManagementAgentInformation command to determine whether a Symantec Management Agent is installed and ACCs are stored locally.

    .LINK
    https://www.mdsec.co.uk/2024/12/extracting-account-connectivity-credentials-accs-from-symantec-management-agent-aka-altiris/
    #>

    [CmdletBinding()]
    param (
        [UInt32] $BaseSeverity
    )

    process {
        $SummaryList = @()
        $AgentInfo = Get-SymantecManagementAgentInformation
        $Vulnerable = $false

        if ($AgentInfo) {
            if ($AgentInfo.AccUserNamePath -and $AgentInfo.AccUserPasswordPath) {
                $Vulnerable = $true
            }
        }

        if ($Vulnerable) {
            $SummaryList += "Symantec Account Connectivity Credentials (ACCs) appear to be stored on this system."
        }
        else {
            $SummaryList += "No Symantec Account Connectivity Credential (ACC) was found on this system."
        }

        $CheckResult = New-Object -TypeName PSObject
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Result" -Value $AgentInfo
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Severity" -Value $(if ($Vulnerable) { $BaseSeverity } else { $script:SeverityLevel::None })
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Summary" -Value ($SummaryList -join " ")
        $CheckResult
    }
}

function Invoke-ScomRunAsAccountCredentialCheck {
    <#
    .SYNOPSIS
    Check whether the event logs contain traces of SCOM Run As accounts being used locally. If so, the clear-text credentials of those accounts can be extracted from the registry with administrator privileges.

    Author: @itm4n
    License: BSD 3-Clause

    .DESCRIPTION
    This aims at identifying SCOM "Run As" accounts. When present those accounts are stored in the registry. However, the enumeration of the sub-key under which they can be found requires administrator privileges. As pointed out in the blog post referenced below, though, low-privilege users can check the event logs to find traces of such accounts being used locally. Events with ID 7026 (information / log on success) or 7002 (error / log on failure) can be used for that purpose most notably because a SCOM agent regularly checks whether the credentials are valid. If so, the account's name can be found in the log message.

    .EXAMPLE
    PS C:\>  Invoke-ScomRunAsAccountCredentialCheck
    EventID       : 7026
    TimeGenerated : 2026-01-21 - 13:31:08
    Account       : FOUNDATION\svc_scom_runas
    Message       : The Health Service successfully logged on the RunAs account FOUNDATION\svc_scom_runas for management group SCOM-MG

    .LINK
    https://specterops.io/blog/2025/12/10/scommand-and-conquer-attacking-system-center-operations-manager-part-1/
    #>

    [CmdletBinding()]
    param (
        [UInt32] $BaseSeverity
    )

    process {
        $SummaryList = @()
        $AllResults = @()
        $Accounts = @()
        $OperationsManagerEventLogs = Get-WinEvent -LogName "Operations Manager" -ErrorAction SilentlyContinue

        foreach ($OperationsManagerEventLog in $OperationsManagerEventLogs) {

            if ($OperationsManagerEventLog.Message -match ".*on the RunAs account (.+) for management group") {

                $AccountName = $Matches[1]
                if ($Accounts -contains $AccountName) { continue }
                $Accounts += $AccountName

                $Result = New-Object -TypeName PSObject
                $Result | Add-Member -MemberType "NoteProperty" -Name "Id" -Value $OperationsManagerEventLog.Id
                $Result | Add-Member -MemberType "NoteProperty" -Name "TimeCreated" -Value $(Convert-DateToString -Date $OperationsManagerEventLog.TimeCreated -IncludeTime)
                $Result | Add-Member -MemberType "NoteProperty" -Name "Account" -Value $AccountName
                $Result | Add-Member -MemberType "NoteProperty" -Name "Message" -Value $OperationsManagerEventLog.Message
                $AllResults += $Result
            }
        }

        if ($AllResults) {
            $SummaryList += "Traces of a SCOM `"run as`" account were found in the event logs."
        }
        else {
            $SummaryList += "No trace of a SCOM `"run as`" account was found in the event logs."
        }

        $CheckResult = New-Object -TypeName PSObject
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Result" -Value $AllResults
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Severity" -Value $(if ($AllResults) { $BaseSeverity } else { $script:SeverityLevel::None })
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Summary" -Value ($SummaryList -join " ")
        $CheckResult
    }
}

function Invoke-VncCredentialCheck {
    <#
    .SYNOPSIS
    Check whether a VNC server is installed, and if so attempt to read and decrypt the password.

    Author: @itm4n
    License: BSD 3-Clause

    .DESCRIPTION
    This cmdlet identifies common VNC server software, and attempts to extract credential information from known locations on the disk or in the registry. It should be noted that some of the VNC servers restrict access to their registry keys to administrators.

    .EXAMPLE
    PS C:\> Invoke-VncCredentialCheck

    Name            : RealVNC
    Path            : C:\Program Files\RealVNC
    PasswordPath    : HKLM\SOFTWARE\RealVNC\vncserver
    PasswordSetting : Password
    PasswordData    : (null)
    Password        : (null)
    AccessError     : Requested registry access is not allowed.

    Name            : TightVNC
    Path            : C:\Program Files\TightVNC
    PasswordPath    : HKCU\Software\TightVNC\Server
    PasswordSetting : Password
    PasswordData    : 6E4E44FD4B6EDDB3
    Password        : T1ghtVNC
    AccessError     : (null)

    Name            : TightVNC
    Path            : C:\Program Files\TightVNC
    PasswordPath    : HKCU\Software\TightVNC\Server
    PasswordSetting : PasswordViewOnly
    PasswordData    : 6E4E44FD4B6EDDB3
    Password        : T1ghtVNC
    AccessError     : (null)

    Name            : UltraVNC
    Path            : C:\Program Files\uvnc bvba\UltraVNC
    PasswordPath    : ultravnc.ini
    PasswordSetting : passwd
    PasswordData    : 4599459F23BD1B914E
    Password        : Ultr4VNC
    AccessError     : (null)

    Name            : UltraVNC
    Path            : C:\Program Files\uvnc bvba\UltraVNC
    PasswordPath    : ultravnc.ini
    PasswordSetting : passwd2
    PasswordData    : 4599459F23BD1B914E
    Password        : Ultr4VNC
    AccessError     : (null)

    Name            : TigerVNC
    Path            : C:\Program Files\TigerVNC
    PasswordPath    : HKLM\SOFTWARE\TigerVNC\WinVNC4
    PasswordSetting : Password
    PasswordData    : (null)
    Password        : (null)
    AccessError     : Requested registry access is not allowed.

    .NOTES
    The list of registry paths and file paths was mostly built based on the information provided in the GitHub repository 'PasswordDecrypts' (see reference in the LINK section). All VNC servers tested in this check were also installed locally in a test environment to double-check the paths and correct them if needed. The routine to decrypt VNC passwords was taken from the repository 'VNC-Hunt' (see reference in the LINK section).

    .LINK
    https://github.com/frizb/PasswordDecrypts
    https://github.com/The-Viper-One/VNC-Hunt/blob/main/VNC-Hunt.ps1
    #>

    [CmdletBinding()]
    param (
        [UInt32] $BaseSeverity
    )

    begin {
        $AllResults = @()
        $VncSettingHashTable = @{
            "RealVNC"  = @( "Registry", "HKLM\SOFTWARE\RealVNC\vncserver", "Password" )
            "TigerVNC" = @( "Registry", "HKLM\SOFTWARE\TigerVNC\WinVNC4", "Password" )
            "TightVNC" = @( "Registry", "HKCU\Software\TightVNC\Server", "Password,PasswordViewOnly" )
            "UltraVNC" = @( "File", "ultravnc.ini", "passwd,passwd2" )
        }

        function VncPasswordDecrypt {
            param ([String] $Encoded)

            try {
                $EncryptedBytes = [Byte[]] -split ($Encoded -replace '..', '0x$& ')
                $FixedKey = [Byte[]] (0xe8, 0x4a, 0xd6, 0x60, 0xc4, 0x72, 0x1a, 0xe0)

                if ($EncryptedBytes.Length % 8 -ne 0) {
                    $PaddedBytesLength = [Math]::Ceiling($EncryptedBytes.Length / 8) * 8
                    $PaddedBytes = New-Object Byte[] ($PaddedBytesLength)
                    [Array]::Copy($EncryptedBytes, $PaddedBytes, $EncryptedBytes.Length)
                    $EncryptedBytes = $PaddedBytes
                }

                $DesProvider = [System.Security.Cryptography.DES]::Create()
                $DesProvider.Key = $FixedKey
                $DesProvider.Mode = [System.Security.Cryptography.CipherMode]::ECB
                $DesProvider.Padding = [System.Security.Cryptography.PaddingMode]::None

                $DesDecryptor = $DesProvider.CreateDecryptor()
                $DecryptedBytes = $DesDecryptor.TransformFinalBlock($EncryptedBytes, 0, $EncryptedBytes.Length)
                $DecryptedPassword = ([System.Text.Encoding]::ASCII.GetString($DecryptedBytes)).Trim([char]0)
                $DecryptedPassword = $DecryptedPassword.Substring(0, [Math]::Min($DecryptedPassword.Length, 8))

                return $DecryptedPassword
            }
            catch {
                Write-Warning "Failed to decrypt value '$($Encoded)': $($_.Exception.Message)"
            }

            return $null
        }
    }

    process {
        foreach ($VncSoftware in $VncSettingHashTable.Keys) {
            $SettingType = $VncSettingHashTable[$VncSoftware][0]
            $SettingPath = $VncSettingHashTable[$VncSoftware][1]
            $InstallPath = Get-InstalledApplication | Where-Object { ($_.Name -eq $VncSoftware) -or ($_.DisplayName -eq $VncSoftware) } | Select-Object -ExpandProperty Location
            $TargetPath = ""
            switch ($SettingType) {
                "Registry" {
                    $TargetPath = "Registry::$($SettingPath)"
                }
                "File" {
                    if (-not [String]::IsNullOrEmpty($InstallPath)) {
                        $TargetPath = Join-Path -Path $InstallPath -ChildPath $SettingPath
                    }
                }
                default {
                    throw "Unhandled setting type for '$($VncSoftware)': $($SettingType)"
                }
            }

            if ([String]::IsNullOrEmpty($TargetPath)) { continue }
            if (-not (Test-Path -Path $TargetPath)) { continue }

            foreach ($SettingValue in $VncSettingHashTable[$VncSoftware][2].Split(',')) {
                $AccessError = $null
                switch ($SettingType) {
                    "Registry" {
                        $SettingData = (Get-ItemProperty -Path $TargetPath -Name $SettingValue -ErrorAction SilentlyContinue -ErrorVariable AccessError).$SettingValue
                        if (($null -ne $SettingData) -and ($SettingData -is [Byte[]])) {
                            $SettingData = ($SettingData | ForEach-Object { $_.ToString("X2") }) -join ""
                        }
                    }
                    "File" {
                        $Pattern = "$($SettingValue)="
                        $SettingData = (Get-Content -Path $TargetPath -ErrorAction SilentlyContinue -ErrorVariable AccessError | Select-String -Pattern $Pattern)
                        if ($null -ne $SettingData) {
                            $SettingData = $SettingData -replace $Pattern, ""
                        }
                    }
                }

                $DecryptedPassword = ""
                if (-not [String]::IsNullOrEmpty($SettingData)) {
                    # Make sure the encoded password contains 16 bytes at most
                    if ($SettingData -match "^[a-fA-F0-9]{0,32}$") {
                        $DecryptedPassword = VncPasswordDecrypt -Encoded $SettingData
                    }
                }

                $Result = New-Object -TypeName PSObject
                $Result | Add-Member -MemberType "NoteProperty" -Name "Name" -Value $VncSoftware
                $Result | Add-Member -MemberType "NoteProperty" -Name "Path" -Value $InstallPath
                $Result | Add-Member -MemberType "NoteProperty" -Name "PasswordPath" -Value $SettingPath
                $Result | Add-Member -MemberType "NoteProperty" -Name "PasswordSetting" -Value $SettingValue
                $Result | Add-Member -MemberType "NoteProperty" -Name "PasswordData" -Value $(if ([String]::IsNullOrEmpty($SettingData)) { "(null)" } else { $SettingData })
                $Result | Add-Member -MemberType "NoteProperty" -Name "Password" -Value $(if ([String]::IsNullOrEmpty($DecryptedPassword)) { "(null)" } else { $DecryptedPassword })
                $Result | Add-Member -MemberType "NoteProperty" -Name "AccessError" -Value $(if ([String]::IsNullOrEmpty($AccessError)) { "(null)" } else { $AccessError.Exception.Message })
                $AllResults += $Result
            }
        }

        $CheckResult = New-Object -TypeName PSObject
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Result" -Value $AllResults
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Severity" -Value $(if ($AllResults) { $BaseSeverity } else { $script:SeverityLevel::None })
        $CheckResult
    }
}

function Invoke-PersonalCertificateCheck {
    <#
    .SYNOPSIS
    Get information about machine and user personal certificates.

    Author: @itm4n
    License: BSD 3-Clause

    .DESCRIPTION
    This cmdlet enumerates machine and user personal certificates.
    #>

    [CmdletBinding()]
    param (
        [UInt32] $BaseSeverity
    )

    process {
        $Results = Get-PersonalCertificateInformation

        $CheckResult = New-Object -TypeName PSObject
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Result" -Value $Results
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Severity" -Value $(if ($Results) { $BaseSeverity } else { $script:SeverityLevel::None })
        $CheckResult
    }
}