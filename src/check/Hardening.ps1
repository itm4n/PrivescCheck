function Invoke-UserAccountControlCheck {
    <#
    .SYNOPSIS
    Checks whether UAC (User Access Control) is enabled

    Author: @itm4n
    License: BSD 3-Clause

    .DESCRIPTION
    The state of UAC can be determined based on the value of the parameter "EnableLUA" in the following registry key:
    HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System
    0 = Disabled
    1 = Enabled

    .EXAMPLE
    PS C:\> Invoke-UserAccountControlCheck | fl

    Key         : HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System
    Value       : EnableLUA
    Data        : 1
    Description : UAC is enabled.

    Key         : HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System
    Value       : LocalAccountTokenFilterPolicy
    Data        : (null)
    Description : Only the built-in Administrator account (RID 500) can be granted a high integrity token when authenticating remotely (default).

    Key         : HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System
    Value       : FilterAdministratorToken
    Data        : (null)
    Description : The built-in administrator account (RID 500) is granted a high integrity token when authenticating remotely (default).

    .NOTES
    "UAC was formerly known as Limited User Account (LUA)."
    IF EnableLUA = 0
        -> UAC is completely disabled, no other restriction can apply.
    ELSE
        -> UAC is enabled (default).
        IF LocalAccountTokenFilterPolicy = 1
            -> Every member of the local Administrators group is granted a high integrity token for remote connections.
        ELSE
            -> Only the default local Administrator account (with RID 500) is granted a high integrity token for remote connections (default).
            IF FilterAdministratorToken = 0
                -> The default local Administrator account (with RID 500) is granted a high integrity token for remote connections (default).
            ELSE
                -> The access token of the default local Administrator account (with RID 500) is filtered.

    .LINK
    https://docs.microsoft.com/en-us/windows-hardware/customize/desktop/unattend/microsoft-windows-lua-settings-enablelua
    https://labs.f-secure.com/blog/enumerating-remote-access-policies-through-gpo/
    #>

    [CmdletBinding()]
    param(
        [UInt32] $BaseSeverity
    )

    begin {
        $AllResults = @()
        $Vulnerable = $false

        $DefaultAdminInfo = Get-LocalUserInformation | Where-Object { $_.UserId -eq 500 }
    }

    process {
        # Check whether UAC is enabled.
        $RegKey = "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System"
        $RegValue = "EnableLUA"
        $RegData = (Get-ItemProperty -Path "Registry::$($RegKey)" -Name $RegValue -ErrorAction SilentlyContinue).$RegValue

        if ($RegData -ge 1) {
            $Description = "UAC is enabled."
        }
        else {
            $Description = "UAC is not enabled."
            $Vulnerable = $true
        }

        $Result = New-Object -TypeName PSObject
        $Result | Add-Member -MemberType "NoteProperty" -Name "Key" -Value $RegKey
        $Result | Add-Member -MemberType "NoteProperty" -Name "Value" -Value $RegValue
        $Result | Add-Member -MemberType "NoteProperty" -Name "Data" -Value "$(if ($null -eq $RegData) { "(null)" } else { $RegData })"
        $Result | Add-Member -MemberType "NoteProperty" -Name "Vulnerable" -Value $(($null -eq $RegData) -or ($RegData -eq 0))
        $Result | Add-Member -MemberType "NoteProperty" -Name "Description" -Value $Description
        $AllResults += $Result

        # If UAC is enabled, check LocalAccountTokenFilterPolicy to determine if only the built-in
        # administrator can get a high integrity token remotely or if any local user that is a
        # member of the Administrators group can also get one.
        $RegKey = "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
        $RegValue = "LocalAccountTokenFilterPolicy"
        $RegData = (Get-ItemProperty -Path "Registry::$($RegKey)" -Name $RegValue -ErrorAction SilentlyContinue).$RegValue

        if ($RegData -ge 1) {
            $Description = "Local users that are members of the Administrators group are granted a high integrity token when authenticating remotely."
            $Vulnerable = $true
        }
        else {
            $Description = "Only the built-in Administrator account (RID 500) can be granted a high integrity token when authenticating remotely (default)."
        }

        $Result = New-Object -TypeName PSObject
        $Result | Add-Member -MemberType "NoteProperty" -Name "Key" -Value $RegKey
        $Result | Add-Member -MemberType "NoteProperty" -Name "Value" -Value $RegValue
        $Result | Add-Member -MemberType "NoteProperty" -Name "Data" -Value "$(if ($null -eq $RegData) { "(null)" } else { $RegData })"
        $Result | Add-Member -MemberType "NoteProperty" -Name "Vulnerable" -Value $($RegData -ge 1)
        $Result | Add-Member -MemberType "NoteProperty" -Name "Description" -Value $Description
        $AllResults += $Result

        # If LocalAccountTokenFilterPolicy != 1, i.e. local admins other than RID 500 are not granted a
        # high integrity token. However, we need to check if other restrictions apply to the built-in
        # administrator as well.
        $RegKey = "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
        $RegValue = "FilterAdministratorToken"
        $RegData = (Get-ItemProperty -Path "Registry::$($RegKey)" -Name $RegValue -ErrorAction SilentlyContinue).$RegValue

        $FilterAdministratorTokenVulnerable = $false

        if ($RegData -ge 1) {
            $Description = "The built-in Administrator account (RID 500) is only granted a **medium** integrity token when authenticating remotely."
        }
        else {
            $Description = "The built-in administrator account (RID 500) is granted a **high** integrity token when authenticating remotely (default)."

            # The configuration could be "vulnerable", unless the default local administrator
            # account is disabled, so let's check that.
            if ($null -ne $DefaultAdminInfo) {
                if ($DefaultAdminInfo.Active) {
                    $Description = "$($Description) The default local administrator account is enabled."
                    $FilterAdministratorTokenVulnerable = $true
                }
                else {
                    $Description = "$($Description) The default local administrator account is disabled."
                }
            }
            else {
                $FilterAdministratorTokenVulnerable = $true
            }
        }

        $Result = New-Object -TypeName PSObject
        $Result | Add-Member -MemberType "NoteProperty" -Name "Key" -Value $RegKey
        $Result | Add-Member -MemberType "NoteProperty" -Name "Value" -Value $RegValue
        $Result | Add-Member -MemberType "NoteProperty" -Name "Data" -Value "$(if ($null -eq $RegData) { "(null)" } else { $RegData })"
        $Result | Add-Member -MemberType "NoteProperty" -Name "Vulnerable" -Value $FilterAdministratorTokenVulnerable
        $Result | Add-Member -MemberType "NoteProperty" -Name "Description" -Value $Description
        $AllResults += $Result

        $CheckResult = New-Object -TypeName PSObject
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Result" -Value $AllResults
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Severity" -Value $(if ($Vulnerable) { $BaseSeverity } else { $script:SeverityLevel::None })
        $CheckResult
    }
}

function Invoke-LapsCheck {
    <#
    .SYNOPSIS
    Checks whether LAPS (Local Admin Password Solution) is enabled

    Author: @itm4n
    License: BSD 3-Clause

    .DESCRIPTION
    This cmdlet checks whether LAPS legacy or LAPSv2 is configured and enforced. If so, LAPS settings are returned along with a description.

    .LINK
    https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-management-policy-settings
    #>

    [CmdletBinding()]
    param(
        [UInt32] $BaseSeverity
    )

    begin {
        function New-LapsSettingObject {
            param($Name, $Policy, $Default, $Description)
            $Item = New-Object -TypeName PSObject
            $Item | Add-Member -MemberType "NoteProperty" -Name "Name" -Value $Name
            $Item | Add-Member -MemberType "NoteProperty" -Name "Policy" -Value "LAPS > $($Policy)"
            $Item | Add-Member -MemberType "NoteProperty" -Name "Default" -Value $Default
            $Item | Add-Member -MemberType "NoteProperty" -Name "Description" -Value $Description
            $Item
        }

        $Vulnerable = $false
        $LapsEnforced = $false
        $LapsResult = @()

        $RootKeys = @(
            "HKLM\Software\Microsoft\Policies\LAPS",
            "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS",
            "HKLM\Software\Microsoft\Windows\CurrentVersion\LAPS\Config"
        )

        $BackupDirectoryDescriptions = @(
            "The local administrator password is not backed up (default).",
            "The local administrator password is backed up to Azure Active Directory.",
            "The local administrator password is backed up to Active Directory."
        )

        $PasswordComplexityDescriptions = @(
            "NOT_USED",
            "Password complexity: large letters.",
            "Password complexity: large letters + small letters.",
            "Password complexity: large letters + small letters + numbers.",
            "Password complexity: large letters + small letters + numbers + specials."
        )

        $ADPasswordEncryptionEnabledDescriptions = @(
            "The managed password is not encrypted before being sent to Active Directory.",
            "The managed password is encrypted before being sent to Active Directory (default)."
        )

        $PostAuthenticationActionsDescriptions = @(
            # 0000 = Disabled
            "Disabled - take no actions",
            # 0001 = Reset password
            "Reset the password",
            # 0010 = Logoff
            "NOT_USED",
            # 0011 = Reset password + logoff
            "Reset the password and logoff the managed account.",
            # 0100 = Reboot the device
            "NOT_USED",
            # 0101 = Reset the password + reboot the device
            "Reset the password and reboot the device"
        )

        $ADBackupDSRMPasswordDescriptions = @(
            "The DSRM administrator account password is not managed and backed up to Active Directory (default)."
            "The DSRM administrator account password is managed and backed up to Active Directory."
        )

        $PasswordExpirationProtectionEnabledDescriptions = @(
            "Password expiration time may be longer than required by `"Password Settings`" policy.",
            "Password expiration time may not be longer than required by `"Password Settings`" policy (default)."
        )

        $AdmPwdEnabledDescriptions = @(
            "The local administrator password is not managed (default).",
            "The local administrator password is managed."
        )

        $LapsSettings = @(
            (New-LapsSettingObject -Name "BackupDirectory" -Policy "Configure password backup directory" -Default 0 -Description $BackupDirectoryDescriptions),
            (New-LapsSettingObject -Name "AdministratorAccountName" -Policy "Name of administrator account to manage" -Default "Well known Administrator account" -Description "This policy setting specifies a custom Administrator account name to manage the password for."),
            (New-LapsSettingObject -Name "PasswordAgeDays" -Policy "Password Settings" -Default 30 -Description "Password age in days (min: 1; max: 365; default:30)."),
            (New-LapsSettingObject -Name "PasswordLength" -Policy "Password Settings" -Default 14 -Description "Password length (min: 8; max: 64; default: 14)."),
            (New-LapsSettingObject -Name "PasswordComplexity" -Policy "Password Settings" -Default 4 -Description $PasswordComplexityDescriptions),
            (New-LapsSettingObject -Name "PostAuthenticationResetDelay" -Policy "Post-authentication actions" 24 -Description "Amount of time (in hours) to wait after an authentication before executing the specified post-authentication actions."),
            (New-LapsSettingObject -Name "PostAuthenticationActions" -Policy "Post-authentication actions" -Default 3 -Description $PostAuthenticationActionsDescriptions),
            (New-LapsSettingObject -Name "ADPasswordEncryptionEnabled" -Policy "Enable password encryption" -Default 1 -Description $ADPasswordEncryptionEnabledDescriptions),
            (New-LapsSettingObject -Name "ADPasswordEncryptionPrincipal" -Policy "Configure authorized password decryptors" -Default "Domain Admins" -Description "Group who is authorized to decrypt encrypted passwords (default: Domain Admins)."),
            (New-LapsSettingObject -Name "ADEncryptedPasswordHistorySize" -Policy "Configure size of encrypted password history" -Default 0 -Description "Number of encrypted passwords stored in Active Directory (min: 0; max: 12; default: 0)."),
            (New-LapsSettingObject -Name "ADBackupDSRMPassword" -Policy "Enable password backup for DSRM accounts" -Default 0 -Description $ADBackupDSRMPasswordDescriptions),
            (New-LapsSettingObject -Name "PasswordExpirationProtectionEnabled" -Policy "Do not allow password expiration time longer than required by policy" -Default 1 -Description $PasswordExpirationProtectionEnabledDescriptions)
        )
    }

    process {

        $SummaryList = @()

        if (-not (Test-IsDomainJoined)) {
            $SummaryList += "The machine is not domain-joined, this check is irrelevant."
        }
        else {
            $LapsItem = New-LapsSettingObject -Name "BackupDirectory" -Policy "Configure password backup directory" -Default 0 -Description $BackupDirectoryDescriptions
            $LapsItem | Add-Member -MemberType "NoteProperty" -Name "Key" -Value $RootKeys[0]
            $LapsItem | Add-Member -MemberType "NoteProperty" -Name "Value" -Value "(null)"
            $LapsItem.Description = $LapsItem.Description[0]

            foreach ($RootKey in $RootKeys) {

                $Settings = Get-ItemProperty -Path "Registry::$($RootKey)" -ErrorAction SilentlyContinue
                $ConfigFound = $false

                foreach ($LapsSetting in $LapsSettings) {
                    $SettingValue = $Settings.$($LapsSetting.Name)

                    if (($LapsSetting.Name -eq "BackupDirectory") -and ($null -eq $SettingValue)) { $ConfigFound = $true }
                    if ($ConfigFound) { continue }

                    $LapsSetting | Add-Member -MemberType "NoteProperty" -Name "Key" -Value $RootKey
                    $LapsSetting | Add-Member -MemberType "NoteProperty" -Name "Value" -Value $(if ($null -ne $SettingValue) { $SettingValue } else { "(null)" })
                    if ($LapsSetting.Description -is [object[]]) {
                        if ($null -eq $SettingValue) { $SettingValue = $LapsSetting.Default }
                        $SettingDescription = $LapsSetting.Description[$SettingValue]
                    }
                    else {
                        $SettingDescription = $LapsSetting.Description
                    }
                    $LapsSetting.Description = $SettingDescription
                    $LapsResult += $LapsSetting | Select-Object "Policy", "Key", "Default", "Value", "Description"

                    if ($LapsSetting.Name -eq "BackupDirectory") {
                        $LapsItem = $LapsSetting
                        if ($SettingValue -gt 0) { $LapsEnforced = $true }
                    }
                }

                # If a configuration was found in a root key, we must stop the loop.
                if ($LapsResult.Count -ne 0) { break }
            }

            # If LAPS configuration was not found, or if it is not enabled, fall back to
            # checking LAPS legacy.
            if (-not $LapsEnforced) {
                $RegKey = "HKLM\Software\Policies\Microsoft Services\AdmPwd"
                $RegValue = "AdmPwdEnabled"
                $RegDataDefault = 0

                $Settings = Get-ItemProperty -Path "Registry::$($RegKey)" -ErrorAction SilentlyContinue
                $RegData = $Settings.$RegValue

                $LapsLegacyItem = New-Object -TypeName PSObject
                $LapsLegacyItem | Add-Member -MemberType "NoteProperty" -Name "Policy" -Value "Enable local admin password management (LAPS legacy)"
                $LapsLegacyItem | Add-Member -MemberType "NoteProperty" -Name "Key" -Value $RegKey
                $LapsLegacyItem | Add-Member -MemberType "NoteProperty" -Name "Default" -Value $RegDataDefault
                $LapsLegacyItem | Add-Member -MemberType "NoteProperty" -Name "Value" -Value $(if ($null -eq $RegData) { "(null)" } else { $RegData })

                if ($RegData -eq 1) { $LapsEnforced = $true }
                if ($null -eq $RegData) { $RegData = $RegDataDefault }

                $LapsLegacyItem | Add-Member -MemberType "NoteProperty" -Name "Description" -Value $AdmPwdEnabledDescriptions[$RegData]
                $LapsResult += $LapsLegacyItem
            }

            # If LAPS configuration was still not found (legacy or newer), we may return
            # an object representing the default LAPS configuration.
            if (-not $LapsEnforced) {
                $Vulnerable = $true
                $LapsResult += $LapsItem | Select-Object "Policy", "Key", "Default", "Value", "Description"
            }

            if ($Vulnerable) {
                $SummaryList += "LAPS does not appear to be enforced on this system."
            }
            else {
                $SummaryList += "LAPS appears to be enforced on this system."
            }
        }

        $CheckResult = New-Object -TypeName PSObject
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Result" -Value $LapsResult
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Severity" -Value $(if ($Vulnerable) { $BaseSeverity } else { $script:SeverityLevel::None })
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Summary" -Value ($SummaryList -join " ")
        $CheckResult
    }
}

function Invoke-PowerShellSecurityFeatureCheck {
    <#
    .SYNOPSIS
    Check whether PowerShell security features and configured and enabled.

    Author: @itm4n
    License: BSD 3-Clause

    .DESCRIPTION
    This cmdlet retrieves information about the PowerShell security features, and determines whether the configuration is vulnerable.
    #>

    [CmdletBinding()]
    param (
        [UInt32] $BaseSeverity
    )

    begin {
        $Vulnerable = $false
        $MachineConfiguration = Get-PowerShellSecurityFeature -Scope Machine
        $UserConfiguration = Get-PowerShellSecurityFeature -Scope User
    }

    process {
        $Result = New-Object -TypeName PSObject
        $UserConfiguration | ForEach-Object {
            $PropertyName = $_.Name
            if ($null -ne $_.Data) {
                $PropertyToCheck = $_
            }
            else {
                $PropertyToCheck = $MachineConfiguration | Where-Object { $_.Name -eq $PropertyName }
            }

            if ($null -ne $PropertyToCheck.Data) {
                switch ($PropertyToCheck.Type) {
                    "REG_DWORD" { $PropertyValue = [Bool] $PropertyToCheck.Data }
                    "REG_SZ" { $PropertyValue = [String] $PropertyToCheck.Data }
                    "REG_MULTI_SZ" { $PropertyValue = $PropertyToCheck.Data -join ", " }
                }
            }

            $Result | Add-Member -MemberType "NoteProperty" -Name $PropertyName -Value $PropertyValue
        }

        $Description = ""

        if ([String]::IsNullOrEmpty($Result.ExecutionPolicy)) {
            $Vulnerable = $true
            $Description = "$($Description)No execution policy is enforced. "
        }

        if ($Result.ExecutionPolicy -eq "Unrestricted") {
            $Vulnerable = $true
            $Description = "$($Description)All scripts are allowed to run. "
        }

        if ($null -eq $Result.ScriptBlockLoggingEnabled -or $Result.ScriptBlockLoggingEnabled -eq $false) {
            $Vulnerable = $true
            $Description = "$($Description)Script block logging is not enabled. "
        }

        if ($null -eq $Result.ModuleLoggingEnabled -or $Result.ModuleLoggingEnabled -eq $false) {
            $Vulnerable = $true
            $Description = "$($Description)Module logging is not enabled. "
        }

        if (-not $Vulnerable) {
            $Description = "No particular issue was observed."
        }

        $Result | Add-Member -MemberType "NoteProperty" -Name "Description" -Value $Description

        $CheckResult = New-Object -TypeName PSObject
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Result" -Value $Result
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Severity" -Value $(if ($Vulnerable) { $BaseSeverity } else { $script:SeverityLevel::None })
        $CheckResult
    }
}

function Invoke-BitLockerCheck {
    <#
    .SYNOPSIS
    Checks whether BitLocker is enabled.

    Author: @itm4n
    License: BSD 3-Clause

    .DESCRIPTION
    When BitLocker is enabled on the system drive, the value "BootStatus" is set to 1 in the following registry key: 'HKLM\SYSTEM\CurrentControlSet\Control\BitLockerStatus'.

    .EXAMPLE
    PS C:\> Invoke-BitLockerCheck

    MachineRole        : Workstation
    UseAdvancedStartup : 0 - Do not require additional authentication at startup (default)
    EnableBDEWithNoTPM : 0 - Do not allow BitLocker without a compatible TPM (default)
    UseTPM             : 1 - Require TPM (default)
    UseTPMPIN          : 0 - Do not allow startup PIN with TPM (default)
    UseTPMKey          : 0 - Do not allow startup key with TPM (default)
    UseTPMKeyPIN       : 0 - Do not allow startup key and PIN with TPM (default)
    Description        : BitLocker is enabled. Additional authentication is not required at startup. Authentication mode
                        is 'TPM only'.
    #>

    [CmdletBinding()]
    param(
        [UInt32] $BaseSeverity
    )

    begin {
        $MachineRole = Get-MachineRole
        $TpmDeviceInformation = Get-TpmDeviceInformation

        $Config = New-Object -TypeName PSObject
        $Config | Add-Member -MemberType "NoteProperty" -Name "MachineRole" -Value $MachineRole.Role

        if ($null -ne $TpmDeviceInformation) {
            $Config | Add-Member -MemberType "NoteProperty" -Name "TpmPresent" -Value $TpmDeviceInformation.TpmPresent
            if ($TpmDeviceInformation.TpmPresent) {
                # Add TPM information only if one is present.
                $TpmType = Get-TpmDeviceType -ManufacturerId $TpmDeviceInformation.ManufacturerId
                $Config | Add-Member -MemberType "NoteProperty" -Name "TpmVersion" -Value $TpmDeviceInformation.TpmVersion
                $Config | Add-Member -MemberType "NoteProperty" -Name "TpmVendorId" -Value $TpmDeviceInformation.ManufacturerId
                $Config | Add-Member -MemberType "NoteProperty" -Name "TpmVendorName" -Value $TpmDeviceInformation.ManufacturerDisplayName
                $Config | Add-Member -MemberType "NoteProperty" -Name "TpmType" -Value $TpmType
            }
        }
        else {
            $Config | Add-Member -MemberType "NoteProperty" -Name "TpmPresent" -Value "(null)"
        }

        $Vulnerable = $false
        $Severity = $BaseSeverity
    }

    process {
        $SummaryList = @()

        # The machine is not a workstation, no need to check BitLocker configuration.
        if ($MachineRole.Name -ne "WinNT") {
            $SummaryList += "Not a workstation, BitLocker configuration is irrelevant."
        }
        else {
            $BitLockerStatus = Get-BitLockerSystemDriveStatus
            if ($null -ne $BitLockerStatus) {

                $Config | Add-Member -MemberType "NoteProperty" -Name "Encrypted" -Value $BitLockerStatus.Encrypted

                if ($BitLockerStatus.Encrypted -eq $true) {
                    # BitLocker is not enabled.
                    $Config | Add-Member -MemberType "NoteProperty" -Name "HasTpmSecureKey" -Value $BitLockerStatus.HasTpmSecureKey
                    $Config | Add-Member -MemberType "NoteProperty" -Name "HasTpmPlusPinKey" -Value $BitLockerStatus.HasTpmPlusPinKey
                    $Config | Add-Member -MemberType "NoteProperty" -Name "HasTpmPlusStartupKey" -Value $BitLockerStatus.HasTpmPlusStartupKey
                    $Config | Add-Member -MemberType "NoteProperty" -Name "HasExternalKey" -Value $BitLockerStatus.HasExternalKey
                    $Config | Add-Member -MemberType "NoteProperty" -Name "HasPasswordKey" -Value $BitLockerStatus.HasPasswordKey

                    $Protectors = @()
                    $TpmOnly = $false

                    if ($BitLockerStatus.HasTpmSecureKey) {
                        $TpmOnly = $true
                        $TpmProtector = @("TPM")
                        if ($BitLockerStatus.HasTpmPlusPinKey) { $TpmProtector += "PIN"; $TpmOnly = $false }
                        if ($BitLockerStatus.HasTpmPlusStartupKey) { $TpmProtector += "Startup Key"; $TpmOnly = $false }
                        $Protectors += ($TpmProtector -join " + ")
                    }

                    if ($BitLockerStatus.HasExternalKey) {
                        $Protectors += "External Key"
                    }

                    if ($BitLockerStatus.HasPasswordKey) {
                        $Protectors += "Recovery Key"
                    }

                    $Config | Add-Member -MemberType "NoteProperty" -Name "Protectors" -Value ($Protectors -join ", ")

                    if ($TpmOnly) {

                        $Vulnerable = $true
                        $SummaryList += "A TPM protector is configured without a second factor of authentication (TPM only)."

                        if ($null -ne $TpmDeviceInformation) {

                            if ($TpmDeviceInformation.TpmPresent) {

                                # BitLocker TPM only + TPM present -> Is the TPM a discrete TPM?
                                if (($TpmType -band $script:TPM_DEVICE_TYPE::Discrete) -gt 0) {

                                    # BitLocker TPM only + dTPM -> TPM sniffing attack possible, max severity.
                                    $SummaryList += "The machine seems to be equipped with a discrete TPM (dTPM), a TPM sniffing attack is more likely to be performed."
                                    $Severity = $script:SeverityLevel::High
                                }
                                else {
                                    # BitLocker TPM only + vTPM, iTPM, or fTPM -> TPM sniffing attack not possible,
                                    # lower the severity.
                                    $SummaryList += "The machine does not seem to be equipped with a discrete TPM, a TPM sniffing attack is therefore not possible."
                                    $Severity = $script:SeverityLevel::Medium
                                }
                            }
                            else {
                                # BitLocker enabled without TPM
                                $SummaryList += "The machine does not seem to be equipped with a TPM, this check is probably irrelevant."
                                $Severity = $script:SeverityLevel::Low
                            }
                        }
                    } else {
                        if ($BitLockerStatus.HasTpmSecureKey) {
                            $SummaryList += "A TPM protector is configured with an additional factor of authentication."
                        } else {
                            $SummaryList += "No TPM protector is configured."
                        }
                    }

                } else {
                    # BitLocker is not enabled.
                    $Vulnerable = $true
                    $Severity = $script:SeverityLevel::High
                    $SummaryList += "BitLocker is not enabled."

                    if ($null -ne $TpmDeviceInformation) {

                        if ($TpmDeviceInformation.TpmPresent) {
                            # BitLocker not enabled + TPM present -> Is it a virtual machine?
                            if (($TpmType -band $script:TPM_DEVICE_TYPE::Virtual) -gt 0) {
                                $SummaryList += "The machine seems to be equipped with a virtual TPM, this check is probably irrelevant."
                                $Severity = $script:SeverityLevel::Low
                            }
                        }
                        else {
                            # BitLocker not enabled + TPM not present -> Most probably a virtual machine?!
                            $SummaryList += "The machine does not seem to be equipped with a TPM, this check is probably irrelevant."
                            $Severity = $script:SeverityLevel::Low
                        }
                    }
                }
            } else {
                $SummaryList += "Failed to retrieve BitLocker encryption status on system drive."
            }
        }

        $CheckResult = New-Object -TypeName PSObject
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Result" -Value $Config
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Severity" -Value $(if ($Vulnerable) { $Severity } else { $script:SeverityLevel::None })
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Summary" -Value ($SummaryList -join " ")
        $CheckResult
    }
}

function Invoke-LsaProtectionCheck {
    <#
    .SYNOPSIS
    Checks whether LSA protection is supported and enabled

    Author: @itm4n
    License: BSD 3-Clause

    .DESCRIPTION
    This cmdlet checks the status of LSA Protection based on the registry values "RunAsPPL" and "RunAsPPLBoot" under "HKLM\SYSTEM\CurrentControlSet\Control\Lsa". If LSA Protection is enabled, and then the registry values are deleted, this check will report a false positive. Ideally, we would want to check the PPL status of the process directly, but this would require administrator privileges.

    .EXAMPLE
    PS C:\> Invoke-LsaProtectionCheck

    Key          : HKLM\SYSTEM\CurrentControlSet\Control\Lsa
    RunAsPPL     : 2
    RunAsPPLBoot : 2
    Description  : LSA Protection is enabled without UEFI lock (i.e. the feature is not backed by a UEFI variable).

    .EXAMPLE
    PS C:\> Invoke-LsaProtectionCheck

    Key          : HKLM\SYSTEM\CurrentControlSet\Control\Lsa
    RunAsPPL     : 0
    RunAsPPLBoot : 0
    Description  : LSA Protection is not enabled.
    #>

    [CmdletBinding()]
    param(
        [UInt32] $BaseSeverity
    )

    begin {
        $RegKey = "HKLM\SYSTEM\CurrentControlSet\Control\Lsa"
        $OsVersion = Get-WindowsVersionFromRegistry

        $RunAsPplDescriptions = @(
            "LSA Protection is not enabled."
            "LSA Protection is enabled with UEFI lock (i.e. the feature is backed by a UEFI variable)."
            "LSA Protection is enabled without UEFI lock (i.e. the feature is not backed by a UEFI variable)."
        )
    }

    process {
        # Assume the machine is vulnerable
        $Vulnerable = $true

        if (-not ($OsVersion.Major -ge 10 -or (($OsVersion.Major -eq 6) -and ($OsVersion.Minor -ge 3)))) {
            $Description = "LSA protection is not supported on this version of Windows."
        }
        else {
            # Get the value of RunAsPPL
            $RegValue = "RunAsPPL"
            $RunAsPplValue = (Get-ItemProperty -Path "Registry::$($RegKey)" -Name $RegValue -ErrorAction SilentlyContinue).$RegValue

            # Get the value of RunAsPPLBoot
            $RegValue = "RunAsPPLBoot"
            $RunAsPplBootValue = (Get-ItemProperty -Path "Registry::$($RegKey)" -Name $RegValue -ErrorAction SilentlyContinue).$RegValue

            # By default, assume that LSA Protection is not enabled
            $RunAsPpl = 0
            if ($null -ne $RunAsPplValue) {
                # If RunAsPPL is not null, use this value
                $RunAsPpl = $RunAsPplValue
            }
            else {
                # If RunAsPPL is null, but RunAsPPLBoot is not null, use this value
                if ($null -ne $RunAsPplBootValue) {
                    $RunAsPpl = $RunAsPplBootValue
                }
            }

            # RunAsPPL value should be 0, 1, or 2
            if (($RunAsPpl -lt 0) -or ($RunAsPpl -gt 2)) {
                Write-Warning "Unexpected RunAsPPL value: $($RunAsPpl)"
                $Description = "Unexpected RunAsPPL value: $($RunAsPpl)"
            }
            else {
                # If RunAsPPL is greater than 0, LSA Protection is enabled
                if ($RunAsPpl -gt 0) {
                    # LSA Protection is enabled, not vulnerable
                    $Vulnerable = $false
                }
                $Description = $RunAsPplDescriptions[$RunAsPpl]
            }
        }

        $Result = New-Object -TypeName PSObject
        $Result | Add-Member -MemberType "NoteProperty" -Name "Key" -Value $RegKey
        $Result | Add-Member -MemberType "NoteProperty" -Name "RunAsPPL" -Value $(if ($null -eq $RunAsPplValue) { "(null)" } else { $RunAsPplValue })
        $Result | Add-Member -MemberType "NoteProperty" -Name "RunAsPPLBoot" -Value $(if ($null -eq $RunAsPplBootValue) { "(null)" } else { $RunAsPplBootValue })
        $Result | Add-Member -MemberType "NoteProperty" -Name "Description" -Value $Description

        $CheckResult = New-Object -TypeName PSObject
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Result" -Value $Result
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Severity" -Value $(if ($Vulnerable) { $BaseSeverity } else { $script:SeverityLevel::None })
        $CheckResult
    }
}

function Invoke-CredentialGuardCheck {
    <#
    .SYNOPSIS
    Checks whether Credential Guard is supported and enabled

    Author: @itm4n
    License: BSD 3-Clause

    .DESCRIPTION
    This cmdlet checks WMI and registry information to determine whether Credential Guard is configured and running.

    .EXAMPLE
    PS C:\> Invoke-CredentialGuardCheck

    LsaCfgFlagsPolicyKey       : HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard
    LsaCfgFlagsPolicyValue     : LsaCfgFlags
    LsaCfgFlagsPolicyData      : (null)
    LsaCfgFlagsKey             : HKLM\SYSTEM\CurrentControlSet\Control\LSA
    LsaCfgFlagsValue           : LsaCfgFlags
    LsaCfgFlagsData            : (null)
    LsaCfgFlagsDescription     : Credential Guard is not configured.
    CredentialGuardConfigured  : False
    CredentialGuardRunning     : False
    CredentialGuardDescription : Credential Guard is not configured. Credential Guard is not running.

    .NOTES
    Starting with Windows 11 22H2 (Enterprise / Education), Credential Guard is enabled by default if the machine follows all the hardware and software requirements.
    https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/credential-guard-manage
    #>

    [CmdletBinding()]
    param(
        [UInt32] $BaseSeverity
    )

    begin {
        $Vulnerable = $false
    }

    process {
        $SummaryList = @()
        $Result = Get-CredentialGuardConfiguration
        $SystemInformation = Get-SystemInformation

        $WindowsEditionSupported = $false

        # This test encompasses Windows 10 and later versions.
        if ($SystemInformation.ProductName -match "Windows 10") {
            # "Education" is supported.
            if ($SystemInformation.ProductName -match "Education") {
                # But "Pro Education" is not supported.
                if ($SystemInformation.ProductName -notmatch "Pro") {
                    $WindowsEditionSupported = $true
                }
            }
            # "Enterprise" is supported.
            elseif ($SystemInformation.ProductName -match "Enterprise") {
                $WindowsEditionSupported = $true
            }
        }

        $Result | Add-Member -MemberType "NoteProperty" -Name "WindowsProductName" -Value $SystemInformation.ProductName
        $Result | Add-Member -MemberType "NoteProperty" -Name "WindowsProductSupported" -Value $WindowsEditionSupported

        if ($WindowsEditionSupported -and ($null -ne $Result)) {
            if ($null -eq $Result.LsaCfgFlagsPolicyData) {
                $Result.LsaCfgFlagsPolicyData = "(null)"
            }

            if ($null -eq $Result.LsaCfgFlagsData) {
                $Result.LsaCfgFlagsData = "(null)"
            }

            if ($Result.CredentialGuardRunning) {
                $SummaryList += "Credential Guard appears to be running on this system."
            }
            else {
                $Vulnerable = $true
                $SummaryList += "Credential Guard does not appear to be running on this system."
            }
        }
        else {
            $SummaryList += "Credential Guard does not appear to be supported on this system."
        }

        $CheckResult = New-Object -TypeName PSObject
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Result" -Value $Result
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Severity" -Value $(if ($Vulnerable) { $BaseSeverity } else { $script:SeverityLevel::None })
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Summary" -Value ($SummaryList -join " ")
        $CheckResult
    }
}

function Invoke-BiosModeCheck {
    <#
    .SYNOPSIS
    Checks whether UEFI and Secure are supported and enabled

    Author: @itm4n
    License: BSD 3-Clause

    .DESCRIPTION
    Invokes the helper functions Get-UEFIStatus and Get-SecureBootStatus

    .EXAMPLE
    PS C:\> Invoke-BiosModeCheck

    Name        Vulnerable Description
    ----        ---------- -----------
    UEFI             False BIOS mode is UEFI.
    Secure Boot       True Secure Boot is not enabled.
    #>

    [CmdletBinding()]
    param(
        [UInt32] $BaseSeverity
    )

    begin {
        $AllResults = @()
        $Vulnerable = $false
    }

    process {
        $Uefi = Get-UEFIStatus
        $SecureBoot = Get-SecureBootStatus

        # If BIOS mode is not set to UEFI or if Secure Boot is not enabled, consider
        # the machine is vulnerable.
        if (($Uefi.Status -eq $false) -or ($SecureBoot.Data -eq 0)) {
            $Vulnerable = $true
        }

        $ConfigItem = New-Object -TypeName PSObject
        $ConfigItem | Add-Member -MemberType "NoteProperty" -Name "Name" -Value $Uefi.Name
        $ConfigItem | Add-Member -MemberType "NoteProperty" -Name "Vulnerable" -Value ($Uefi.Status -eq $false)
        $ConfigItem | Add-Member -MemberType "NoteProperty" -Name "Description" -Value $Uefi.Description
        $AllResults += $ConfigItem

        $ConfigItem = New-Object -TypeName PSObject
        $ConfigItem | Add-Member -MemberType "NoteProperty" -Name "Name" -Value "Secure Boot"
        $ConfigItem | Add-Member -MemberType "NoteProperty" -Name "Vulnerable" -Value ($SecureBoot.Data -eq 0)
        $ConfigItem | Add-Member -MemberType "NoteProperty" -Name "Description" -Value $SecureBoot.Description
        $AllResults += $ConfigItem

        $CheckResult = New-Object -TypeName PSObject
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Result" -Value $AllResults
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Severity" -Value $(if ($Vulnerable) { $BaseSeverity } else { $script:SeverityLevel::None })
        $CheckResult
    }
}

function Invoke-AppLockerCheck {
    <#
    .SYNOPSIS
    Short description

    .DESCRIPTION
    Long description

    .PARAMETER BaseSeverity
    Parameter description

    .EXAMPLE
    An example

    .NOTES
    General notes
    #>

    [CmdletBinding()]
    param(
        [UInt32] $BaseSeverity
    )

    process {
        $AppLockerPolicy = Get-AppLockerRule -FilterLevel 0

        if ($null -eq $AppLockerPolicy) {
            $RuleCount = 0
            $Description = "AppLocker does not seem to be configured."
            $Vulnerable = $True
        }
        else {
            $RuleCount = $AppLockerPolicy.Count
            $Description = "AppLocker seems to be configured with $($RuleCount) 'allow' rules."
            $Vulnerable = $False
        }

        $AppLockerConfigured = New-Object -TypeName PSObject
        $AppLockerConfigured | Add-Member -MemberType "NoteProperty" -Name "RuleCount" -Value $RuleCount
        $AppLockerConfigured | Add-Member -MemberType "NoteProperty" -Name "Description" -Value $Description

        $CheckResult = New-Object -TypeName PSObject
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Result" -Value $AppLockerConfigured
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Severity" -Value $(if ($Vulnerable) { $BaseSeverity } else { $script:SeverityLevel::None })
        $CheckResult
    }
}

function Invoke-AppLockerPolicyCheck {
    <#
    .SYNOPSIS
    Check whether an AppLocker policy is defined and, if so, whether it contains rules that can be bypassed in the context of the current user.

    Author: @itm4n
    License: BSD 3-Clause

    .DESCRIPTION
    This cmdlet first retrieves potentially vulnerable AppLocker rules thanks to the cmdlet "Get-AppLockerRule". It then sorts them by their likelihood of exploitation, and excludes this information from the output. Only the human-readable "risk" level is returned for each item.

    .EXAMPLE
    PS C:\> Invoke-AppLockerPolicyCheck

    [snip]

    RuleCollectionType            : Exe
    RuleCollectionEnforcementMode : Enabled
    RuleName                      : APPLOCKER_EXE_DUMMY_ALLOW
    RuleDescription               : C:\DUMMY\*
    RuleUserOrGroupSid            : S-1-5-11
    RuleAction                    : Allow
    RuleCondition                 : Path='C:\DUMMY\*'
    RuleExceptions                : (null)
    Description                   : This rule allows files to be executed from a location where the current user has write access.
    Level                         : High

    [snip]
    #>

    [CmdletBinding()]
    param(
        [UInt32] $BaseSeverity
    )

    process {
        # Find AppLocker rules that can be bypassed, with a likelihood of
        # exploitation from low to high.
        $AppLockerPolicy = Get-AppLockerRule -FilterLevel 1 | Sort-Object -Property "Level" -Descending | Select-Object -Property "*" -ExcludeProperty "Level"

        $CheckResult = New-Object -TypeName PSObject
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Result" -Value $AppLockerPolicy
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Severity" -Value $(if ($AppLockerPolicy) { $BaseSeverity } else { $script:SeverityLevel::None })
        $CheckResult
    }
}

function Invoke-FileExtensionAssociationCheck {
    <#
    .SYNOPSIS
    Check whether dangerous default file extensions such as '.bat' or '.wsh' are associated to a text editor such as 'notepad.exe'.

    Author: @itm4n
    License: BSD 3-Clause

    .DESCRIPTION
    This cmdlet aims at listing default file associations that could be abused by an attacker to gain initial access to a user's computer by tricking them into double clicking a file.

    .EXAMPLE
    PS C:\> Invoke-FileExtensionAssociationCheck

    Extension           Command
    ---------           -------
    .bat                "%1" %*
    .chm                "C:\Windows\hh.exe" %1
    .cmd                "%1" %*
    .com                "%1" %*
    #>

    [CmdletBinding()]
    param(
        [UInt32] $BaseSeverity
    )

    begin {
        $TextEditors = @("Notepad.exe", "Wordpad.exe", "Notepad++.exe")
        $DefaultAssociations = ConvertFrom-EmbeddedTextBlob -TextBlob $script:GlobalConstant.DangerousDefaultFileExtensionAssociations | ConvertFrom-Csv
        $VulnerableAssociations = @()
    }

    process {
        foreach ($DefaultAssociation in $DefaultAssociations) {

            $CurrentExecutable = Get-FileExtensionAssociation -Extension $DefaultAssociation.Extension -Type "Executable"
            if ($null -eq $CurrentExecutable -or $CurrentExecutable -like "*OpenWith.exe*") { continue }

            $CurrentCommand = Get-FileExtensionAssociation -Extension $DefaultAssociation.Extension -Type "Command"

            if (($CurrentExecutable -eq $DefaultAssociation.Executable) -or ($TextEditors -NotContains [System.IO.Path]::GetFileName($CurrentExecutable))) {
                $VulnerableAssociation = New-Object -TypeName PSObject
                $VulnerableAssociation | Add-Member -MemberType "NoteProperty" -Name "Extension" -Value $DefaultAssociation.Extension
                # $VulnerableAssociation | Add-Member -MemberType "NoteProperty" -Name "Executable" -Value $CurrentExecutable
                $VulnerableAssociation | Add-Member -MemberType "NoteProperty" -Name "Command" -Value $CurrentCommand
                $VulnerableAssociations += $VulnerableAssociation
            }
        }

        $CheckResult = New-Object -TypeName PSObject
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Result" -Value $VulnerableAssociations
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Severity" -Value $(if ($VulnerableAssociations.Count) { $BaseSeverity } else { $script:SeverityLevel::None })
        $CheckResult
    }
}

function Invoke-HiddenFilenameExtensionCheck {
    <#
    .SYNOPSIS
    Check whether extensions of known file types are shown in the Explorer.

    Author: @itm4n
    License: BSD 3-Clause

    .DESCRIPTION
    This cmdlet checks whether the Explorer is configured to hide the file name extension of known file types.

    .EXAMPLE
    An example
    #>

    [CmdletBinding()]
    param(
        [UInt32] $BaseSeverity
    )

    begin {
        $RegKey = "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced"
        $RegValue = "HideFileExt"
    }

    process {
        $RegData = (Get-ItemProperty -Path "Registry::$($RegKey)" -Name $RegValue -ErrorAction SilentlyContinue).$RegValue
        if (($null -eq $RegData) -or ($RegData -ge 1)) {
            $IsVulnerable = $true
            $Description = "File name extensions of known file types are hidden in the Explorer."
        }
        else {
            $IsVulnerable = $false
            $Description = "File name extensions of known file types are shown in the Explorer."
        }

        $Config = New-Object -TypeName PSObject
        $Config | Add-Member -MemberType "NoteProperty" -Name "Key" -Value $RegKey
        $Config | Add-Member -MemberType "NoteProperty" -Name "Value" -Value $RegValue
        $Config | Add-Member -MemberType "NoteProperty" -Name "Expected" -Value 0
        $Config | Add-Member -MemberType "NoteProperty" -Name "Data" -Value $(if ($null -eq $RegData) { "(null)" } else { $RegData })
        $Config | Add-Member -MemberType "NoteProperty" -Name "Description" -Value $Description

        $CheckResult = New-Object -TypeName PSObject
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Result" -Value $Config
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Severity" -Value $(if ($IsVulnerable) { $BaseSeverity } else { $script:SeverityLevel::None })
        $CheckResult
    }
}

function Invoke-AttackSurfaceReductionRuleCheck {
    <#
    .SYNOPSIS
    Get information about configured Windows Defender Exploit Guard Attack Surface Reduction (ASR) rules.

    Author: @itm4n
    License: BSD 3-Clause

    .DESCRIPTION
    This cmdlet returns a list of enabled ASR rules.

    .EXAMPLE
    PS C:\> Invoke-AttackSurfaceReductionRuleCheck

    Rule        : Block Office applications from creating executable content
    Id          : 3b576869-a4ec-4529-8536-b80a7769e899
    State       : 2
    Description : Audit

    Rule        : Block Win32 API calls from Office macros
    Id          : 92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b
    State       : 1
    Description : Block
    #>

    [CmdletBinding()]
    param(
        [UInt32] $BaseSeverity
    )

    process {
        $Results = Get-AttackSurfaceReductionRuleFromRegistry | Where-Object { ($null -ne $_.State) -and ($_.State -ne 0) }

        $Result = New-Object -TypeName PSObject
        $Result | Add-Member -MemberType "NoteProperty" -Name "Result" -Value $Results
        $Result | Add-Member -MemberType "NoteProperty" -Name "Severity" -Value $(if ($Results) { $BaseSeverity } else { $script:SeverityLevel::None })
        $Result
    }
}

function Invoke-NameResolutionProtocolCheck {
    <#
    .SYNOPSIS
    Check whether broadcast and multicast name resolution protocols are disabled.

    Author: @itm4n
    License: BSD 3-Clause

    .DESCRIPTION
    This cmdlet retrieves the configuration of name resolution protocols and determines whether they are configured according to best practices.
    #>

    [CmdletBinding()]
    param (
        [UInt32] $BaseSeverity
    )

    process {
        $Vulnerable = $false

        $LlmnrSetting = Get-NameResolutionProtocolConfiguration -Protocol "LLMNR"
        $NetBiosSetting = Get-NameResolutionProtocolConfiguration -Protocol "NetBIOS"
        $MdnsSetting = Get-NameResolutionProtocolConfiguration -Protocol "mDNS"

        if ($LlmnrSetting.Data -ne 0) { $Vulnerable = $true }
        if ($NetBiosSetting.Data -ne 2) { $Vulnerable = $true }
        if ($MdnsSetting.Data -ne 0) { $Vulnerable = $true }

        $AllResults = @($LlmnrSetting, $NetBiosSetting, $MdnsSetting)

        $AllResults | ForEach-Object {
            if ($null -eq $_.Data) { $_.Data = "(null)" }
        }

        $CheckResult = New-Object -TypeName PSObject
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Result" -Value $AllResults
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Severity" -Value $(if ($Vulnerable) { $BaseSeverity } else { $script:SeverityLevel::None })
        $CheckResult
    }
}

function Invoke-Ipv6ConfigurationCheck {
    <#
    .SYNOPSIS
    Check whether IPv6 is disabled globally.

    Author: @itm4n
    License: BSD 3-Clause

    .DESCRIPTION
    This cmdlet relies on the helper function 'Get-IPv6GlobalConfiguration' to get the global state of IPv6, and reports the configuration as vulnerable if it is not disabled.

    .EXAMPLE
    PS C:\> Invoke-Ipv6ConfigurationCheck

    Key                                 : HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters
    Value                               : DisabledComponents
    Data                                : 32
    Default                             : 0
    PreferIPv4OverIPv6                  : True
    DisableIPv6OnAllTunnelInterfaces    : False
    DisableIPv6OnAllNonTunnelInterfaces : False
    Description                         : IPv4 is preferred over IPv6. IPv6 is enabled on all tunnel interfaces (default).
                                          IPv6 is enabled on all non-tunnel interfaces (default).
    #>

    [CmdletBinding()]
    param (
        [UInt32] $BaseSeverity
    )

    begin {
        $Configuration = Get-IPv6GlobalConfiguration
    }

    process {
        $Vulnerable = $false
        if ((-not $Configuration.PreferIPv4OverIPv6) -or (-not $Configuration.DisableIPv6OnAllTunnelInterfaces) -or (-not $Configuration.DisableIPv6OnAllNonTunnelInterfaces)) {
            $Vulnerable = $true
        }

        if ($null -eq $Configuration.Data) {
            $Configuration.Data = "(null)"
        }

        $CheckResult = New-Object -TypeName PSObject
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Result" -Value $Configuration
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Severity" -Value $(if ($Vulnerable) { $BaseSeverity } else { $script:SeverityLevel::None })
        $CheckResult
    }
}

function Invoke-DefaultLocalAdministratorAccountCheck {
    <#
    .SYNOPSIS
    Check whether the default local administrator account is disabled.

    Author: @itm4n
    License: BSD 3-Clause

    .DESCRIPTION
    This cmdlet retrieves detailed information about the default administrator account and determines whether the account is active. The system is considered vulnerable if the default local administrator account is enabled.
    #>

    [CmdletBinding()]
    param (
        [UInt32] $BaseSeverity
    )

    begin {
        $AccountActiveDescriptions = @(
            "The default local administrator account is **disabled**.",
            "The default local administrator account is **enabled**."
        )
    }

    process {
        $Info = Get-LocalUserInformation -Level 3 | Where-Object { $_.UserId -eq 500 }

        $IsActive = ($Info.Flags -band $script:USER_FLAGS::UF_ACCOUNTDISABLE) -eq 0

        if ($Info.LastLogoff -ne 0) {
            $LastLogoff = (Convert-EpochTimeToDateTime -Seconds $Info.LastLogoff).ToLocalTime()
        }

        if ($Info.LastLogon -ne 0) {
            $LastLogon = (Convert-EpochTimeToDateTime -Seconds $Info.LastLogon).ToLocalTime()
        }

        if ($Info.AcctExpires -ne [UInt32]::MaxValue) {
            $AccountExpires = (Convert-EpochTimeToDateTime -Seconds $Info.AcctExpires).ToLocalTime()
        }

        $LocalAdministratorInfo = New-Object -TypeName PSObject
        $LocalAdministratorInfo | Add-Member -MemberType "NoteProperty" -Name "Name" -Value $Info.Name
        $LocalAdministratorInfo | Add-Member -MemberType "NoteProperty" -Name "Comment" -Value $Info.Comment
        $LocalAdministratorInfo | Add-Member -MemberType "NoteProperty" -Name "Active" -Value $IsActive
        $LocalAdministratorInfo | Add-Member -MemberType "NoteProperty" -Name "UserId" -Value $Info.UserId
        $LocalAdministratorInfo | Add-Member -MemberType "NoteProperty" -Name "PrimaryGroupId" -Value $Info.PrimaryGroupId
        $LocalAdministratorInfo | Add-Member -MemberType "NoteProperty" -Name "Priv" -Value $Info.Priv
        $LocalAdministratorInfo | Add-Member -MemberType "NoteProperty" -Name "Flags" -Value $Info.Flags
        $LocalAdministratorInfo | Add-Member -MemberType "NoteProperty" -Name "BadPasswordCount" -Value $Info.BadPasswordCount
        $LocalAdministratorInfo | Add-Member -MemberType "NoteProperty" -Name "NumLogons" -Value $Info.NumLogons
        $LocalAdministratorInfo | Add-Member -MemberType "NoteProperty" -Name "AccountExpires" -Value $AccountExpires
        $LocalAdministratorInfo | Add-Member -MemberType "NoteProperty" -Name "PasswordLastSet" -Value $((Get-Date).AddSeconds(- $Info.PasswordAge))
        $LocalAdministratorInfo | Add-Member -MemberType "NoteProperty" -Name "LastLogon" -Value $LastLogon
        $LocalAdministratorInfo | Add-Member -MemberType "NoteProperty" -Name "LastLogoff" -Value $LastLogoff
        $LocalAdministratorInfo | Add-Member -MemberType "NoteProperty" -Name "Description" -Value $AccountActiveDescriptions[([UInt32]$IsActive)]

        $Vulnerable = $LocalAdministratorInfo.Active -eq $true

        $CheckResult = New-Object -TypeName PSObject
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Result" -Value $LocalAdministratorInfo
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Severity" -Value $(if ($Vulnerable) { $BaseSeverity } else { $script:SeverityLevel::None })
        $CheckResult
    }
}

function Invoke-ClickOnceTrustPromptBehaviorCheck {
    <#
    .SYNOPSIS
    Check whether the ClickOnce trust prompt is disabled for the "Internet" zone.

    Author: @itm4n
    License: BSD 3-Clause

    .DESCRIPTION
    By default, users can choose whether they allow the execution of ClickOnce applications, as long as they are not in the "UntrustedSites" zone. For the "Internet" zone, though, those applications must be signed. However, an attacker could hijack a legitimate application through DLL side loading. To prevent this, it is advised to set the behavior to "Disabled".

    .LINK
    https://posts.specterops.io/less-smartscreen-more-caffeine-ab-using-clickonce-for-trusted-code-execution-1446ea8051c5
    #>

    [CmdletBinding()]
    param (
        [UInt32] $BaseSeverity
    )

    begin {
        $Results = @()
        $Vulnerable = $false
    }

    process {

        foreach ($Setting in $(Get-ClickOnceTrustPromptBehaviorConfiguration)) {

            $EffectiveValue = ""
            if ([string]::IsNullOrEmpty($Setting.Value)) {
                $EffectiveValue = $Setting.Default
            }
            else {
                $EffectiveValue = $Setting.Value
            }

            if (($Setting.Zone -eq "Internet") -and ($EffectiveValue -ne "Disabled")) {
                $Vulnerable = $true
            }

            $DisplayValue = $EffectiveValue
            if ($Setting.IsDefault) {
                $DisplayValue = "$($DisplayValue) (default)"
            }

            $Result = New-Object -TypeName PSObject
            $Result | Add-Member -MemberType "NoteProperty" -Name "Zone" -Value $Setting.Zone
            $Result | Add-Member -MemberType "NoteProperty" -Name "Value" -Value $DisplayValue
            $Result | Add-Member -MemberType "NoteProperty" -Name "Description" -Value $Setting.Description
            $Results += $Result
        }
    }

    end {
        $CheckResult = New-Object -TypeName PSObject
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Result" -Value $Results
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Severity" -Value $(if ($Vulnerable) { $BaseSeverity } else { $script:SeverityLevel::None })
        $CheckResult
    }
}

function Invoke-OfficeMacroConfigurationCheck {
    <#
    .SYNOPSIS
    Check whether Office macros are enabled or disabled with a notification

    Author: @itm4n
    License: BSD 3-Clause

    .DESCRIPTION
    This cmdlet retrieves macro settings for each supported Office product and reports the configuration as vulnerable is macros are enabled or if they are disabled with a notification.

    .EXAMPLE
    PS C:\> Invoke-OfficeMacroConfigurationCheck

    Application : Word
    Version     : 16.0
    Key         : HKEY_CURRENT_USER\Software\Microsoft\Office\16.0\Word
    Value       : VBAWarnings
    Data        : 2
    Description : Disable all macros with notification (default)
    Vulnerable  : True

    Application : Excel
    Version     : 16.0
    Key         : HKEY_CURRENT_USER\Software\Microsoft\Office\16.0\Excel
    Value       : VBAWarnings
    Data        : 2
    Description : Disable all macros with notification (default)
    Vulnerable  : True

    ...

    Application : Excel
    Version     : 16.0
    Key         : HKEY_CURRENT_USER\Software\Microsoft\Office\16.0\Excel
    Value       : XL4MacroWarningFollowVBA
    Data        : 0
    Description : Excel 4.0 macros disabled (default)
    Vulnerable  : False
    #>

    [CmdletBinding()]
    param (
        [UInt32] $BaseSeverity
    )

    process {
        $SummaryList = @()
        $AllResults = @()
        $GlobalVulnerable = $false
        $MacroSettings = Get-MicrosoftOfficeTrustCenterConfiguration | Where-Object { ($_.Value -eq "VBAWarnings") -or ($_.Value -eq "XL4MacroWarningFollowVBA") }

        $Settings = @("VBAWarnings", "XL4MacroWarningFollowVBA")

        $Versions = [String[]] ($MacroSettings | Select-Object -ExpandProperty "Version" -Unique)

        foreach ($Version in $Versions) {

            $MacroSettingsPerVersion = $MacroSettings | Where-Object { $_.Version -eq $Version }
            $Applications = $MacroSettingsPerVersion | Select-Object -ExpandProperty "Application" -Unique

            $ApplicationsVulnerable = @()

            foreach ($Application in $Applications) {

                foreach ($Setting in $Settings) {

                    $SettingValues = [object[]] ($MacroSettingsPerVersion | Where-Object { ($_.Application -eq $Application) -and ($_.Value -eq $Setting) })
                    $SettingValueByPolicy = $SettingValues | Where-Object { $_.Key -like "*\Policies\*" }
                    $SettingValue = $SettingValues | Where-Object { $_.Key -notlike "*\Policies\*" }

                    if (([object[]] $SettingValueByPolicy).Count -gt 1) {
                        Write-Warning "Expected only 1 policy value, got $(([object[]] $SettingValueByPolicy).Count)."
                    }

                    if (([object[]] $SettingValue).Count -gt 1) {
                        Write-Warning "Expected only 1 value, got $(([object[]] $SettingValue).Count)."
                    }

                    if (($null -eq $SettingValueByPolicy) -and ($null -eq $SettingValue)) {
                        continue
                    }

                    $SettingValueToCheck = $SettingValueByPolicy
                    if ($null -eq $SettingValueToCheck) {
                        $SettingValueToCheck = $SettingValue
                    }

                    $Vulnerable = $false

                    switch ($SettingValueToCheck.Value) {

                        "VBAWarnings" {
                            if ($null -ne $SettingValueToCheck.Data) {
                                if (($SettingValueToCheck.Data -eq 1) -or ($SettingValueToCheck.Data -eq 2)) {
                                    $Vulnerable = $true
                                }
                            }
                            else {
                                $Vulnerable = $true
                            }
                        }

                        "XL4MacroWarningFollowVBA" {
                            if ($null -ne $SettingValueToCheck.Data) {
                                if ($SettingValueToCheck.Data -eq 1) {
                                    $Vulnerable = $true
                                }
                            }
                        }
                    }

                    if ($Vulnerable) {
                        $ApplicationsVulnerable += $Application
                        $GlobalVulnerable = $true
                    }

                    $Result = New-Object -TypeName PSObject
                    $Result | Add-Member -MemberType "NoteProperty" -Name "Application" -Value $Application
                    $Result | Add-Member -MemberType "NoteProperty" -Name "Version" -Value $SettingValueToCheck.Version
                    $Result | Add-Member -MemberType "NoteProperty" -Name "Key" -Value $SettingValueToCheck.Key
                    $Result | Add-Member -MemberType "NoteProperty" -Name "Value" -Value $SettingValueToCheck.Value
                    $Result | Add-Member -MemberType "NoteProperty" -Name "Data" -Value $(if ($null -eq $SettingValueToCheck.Data) { "(null)" } else { $SettingValueToCheck.Data })
                    $Result | Add-Member -MemberType "NoteProperty" -Name "Description" -Value $SettingValueToCheck.Description
                    $Result | Add-Member -MemberType "NoteProperty" -Name "Vulnerable" -Value $Vulnerable
                    $AllResults += $Result
                }
            }
        }

        if ($MacroSettings) {
            if ($GlobalVulnerable) {
                $ApplicationsVulnerable = [String[]] ($ApplicationsVulnerable | Sort-Object -Unique)
                $SummaryList += "The execution of Macros appears to not be sufficiently restricted on $($ApplicationsVulnerable.Count) Office application(s) ($($ApplicationsVulnerable -join ", "))."
            }
            else {
                $SummaryList += "The execution of Macros appears to be sufficiently restricted on all Office applications."
            }
        }
        else {
            $SummaryList += "No macro settings found. Microsoft Office is likely not installed on this computer."
        }

        $CheckResult = New-Object -TypeName PSObject
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Result" -Value $AllResults
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Severity" -Value $(if ($GlobalVulnerable) { $BaseSeverity } else { $script:SeverityLevel::None })
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Summary" -Value ($SummaryList -join " ")
        $CheckResult
    }
}

function Invoke-OfficeProtectedViewConfigurationCheck {
    <#
    .SYNOPSIS
    Check whether Office Protected View is enabled on all supported applications

    Author: @itm4n
    License: BSD 3-Clause

    .DESCRIPTION
    This cmdlet checks whether all three Protected View parameters are enabled (default) in Word, Excel and PowerPoint.

    .EXAMPLE
    PS C:\> Invoke-OfficeProtectedViewConfigurationCheck

    Application : Word
    Version     : 16.0
    Key         : HKEY_CURRENT_USER\Software\Microsoft\Office\16.0\Word
    Value       : DisableInternetFilesInPV
    Data        : 0
    Description : Protected View for files originating from the Internet is enabled (default)
    Vulnerable  : False

    Application : Excel
    Version     : 16.0
    Key         : HKEY_CURRENT_USER\Software\Microsoft\Office\16.0\Excel
    Value       : DisableInternetFilesInPV
    Data        :
    Description : Protected View for files originating from the Internet is enabled (default)
    Vulnerable  : False

    Application : PowerPoint
    Version     : 16.0
    Key         : HKEY_CURRENT_USER\Software\Microsoft\Office\16.0\PowerPoint
    Value       : DisableInternetFilesInPV
    Data        :
    Description : Protected View for files originating from the Internet is enabled (default)
    Vulnerable  : False
    #>

    [CmdletBinding()]
    param (
        [UInt32] $BaseSeverity
    )

    process {
        $SummaryList = @()
        $AllResults = @()
        $GlobalVulnerable = $false

        $ProtectedViewSettings = Get-MicrosoftOfficeTrustCenterConfiguration | Where-Object {
            ($_.Value -eq "DisableInternetFilesInPV") -or ($_.Value -eq "DisableUnsafeLocationsInPV") -or ($_.Value -eq "DisableAttachmentsInPV")
        }

        foreach ($ProtectedViewSetting in $ProtectedViewSettings) {

            $Vulnerable = $false

            if (($null -ne $ProtectedViewSetting.Data) -and ($ProtectedViewSetting.Data -eq 1)) {
                $Vulnerable = $true
            }

            if ($Vulnerable) { $GlobalVulnerable = $true }

            $ProtectedViewSetting | Add-Member -MemberType "NoteProperty" -Name "Vulnerable" -Value $Vulnerable
            $AllResults += $ProtectedViewSetting
        }

        if ($ProtectedViewSettings) {
            if ($Vulnerable) {
                $SummaryList += "At least one Protected View setting appears to not be set appropriately."
            }
            else {
                $SummaryList += "All Protected View settings appear to be configured appropriately."
            }
        }
        else {
            $SummaryList += "No Protected View setting found. Microsoft Office is likely not installed on this computer."
        }

        $CheckResult = New-Object -TypeName PSObject
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Result" -Value $AllResults
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Severity" -Value $(if ($GlobalVulnerable) { $BaseSeverity } else { $script:SeverityLevel::None })
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Summary" -Value ($SummaryList -join " ")
        $CheckResult
    }
}

function Invoke-OfficeTrustedLocationsCheck {
    <#
    .SYNOPSIS
    Check whether Office Trusted Locations are enabled and whether they contain any directory modifiable as the current user

    Author: @itm4n
    License: BSD 3-Clause

    .DESCRIPTION
    This cmdlet retrieves the Office Trust Center configuration and then iterates over each Office application to determine whether their Trusted Locations are enabled. If so, it iterates over its list of allowed paths and checks whether they are modifiable as a current user. If Trusted Locations are not disabled globally and if at least one modifiable path is found, the Office application is considered vulnerable.

    .EXAMPLE
    PS C:\> Invoke-OfficeTrustedLocationsCheck

    Application : Word
    Version     : 16.0
    Key         : HKEY_CURRENT_USER\Software\Microsoft\Office\16.0\Word
    Value       : AllLocationsDisabled
    Data        : 0
    Description : Enable Trusted Locations (default)

    Application : Word
    Version     : 16.0
    Key         : HKEY_CURRENT_USER\Software\Microsoft\Office\16.0\Word
    Value       : AllowNetworkLocations
    Data        : 0
    Description : Do not allow Trusted Locations on my network (default)

    Application : Word
    Version     : 16.0
    Key         : HKEY_CURRENT_USER\Software\Microsoft\Office\16.0\Word\Security\Trusted Locations
    Value       : TrustedLocations
    Data        : C:\Users\Admin\AppData\Roaming\Microsoft\Templates; C:\Program Files\Microsoft Office\root\Templates\; C:\Users\Admin\AppData\Roaming\Microsoft\Word\Startup
    Description : Trusted Locations count: 3
    Modifiable  : C:\Users\Admin\AppData\Roaming\Microsoft\Templates; C:\Users\Admin\AppData\Roaming\Microsoft\Word\Startup

    ...
    #>

    [CmdletBinding()]
    param (
        [UInt32] $BaseSeverity
    )

    process {
        $SummaryList = @()
        $AllResults = @()
        $Vulnerable = $false

        $TrustedLocationSettings = Get-MicrosoftOfficeTrustCenterConfiguration | Where-Object { $null -ne $_.Data } | Where-Object {
            ($_.Value -eq "AllLocationsDisabled") -or ($_.Value -eq "AllowNetworkLocations") -or ($_.Value -eq "TrustedLocations") -or ($_.Value -eq "Allow User Locations")
        }

        $Versions = [String[]] ($TrustedLocationSettings | Select-Object -ExpandProperty "Version" -Unique)

        foreach ($Version in $Versions) {

            $Settings = $TrustedLocationSettings | Where-Object { ($_.Version -eq $Version) }

            $AllowUserLocations = $Settings | Where-Object { ($_.Value -eq "Allow User Locations") }
            $UserLocationsAllowed = ($null -eq ($AllowUserLocations | Where-Object { $_.Data -eq 0 }))
            if (-not $UserLocationsAllowed) {
                $SummaryList += "Only policy-defined Trusted Locations are allowed (Office $($Version))."
            }

            $Applications = [String[]] ($Settings | Select-Object -ExpandProperty "Application" -Unique)

            foreach ($Application in $Applications) {

                $AllLocationsDisabled = $Settings | Where-Object { ($_.Application -eq $Application) -and ($_.Value -eq "AllLocationsDisabled") -and ($_.Data -eq 1) }
                if ($null -ne $AllLocationsDisabled) {
                    $SummaryList += "Trusted locations are disabled for '$($Application)' (Office $($Version))."
                    continue
                }

                $TrustedLocations = $Settings | Where-Object { ($_.Application -eq $Application) -and ($_.Value -eq "TrustedLocations") }
                if (-not $UserLocationsAllowed) {
                    $TrustedLocations = $TrustedLocations | Where-Object { $_.Key -like "*\Policies\*" }
                }

                foreach ($TrustedLocation in $TrustedLocations) {

                    $TrustedLocationsModifiable = @()

                    foreach ($TrustedLocationEntry in ([String[]] $TrustedLocation.Data)) {

                        Get-ModifiablePath -Path $TrustedLocationEntry | Where-Object { $_ -and (-not [String]::IsNullOrEmpty($_.ModifiablePath)) } | ForEach-Object {
                            $TrustedLocationsModifiable += $_.ModifiablePath
                        }
                    }

                    $TrustedLocation.Data = $($TrustedLocation.Data -join "; ")

                    if ($TrustedLocationsModifiable) {
                        $Vulnerable = $true
                        $TrustedLocation | Add-Member -MemberType "NoteProperty" -Name "Modifiable" -Value $($TrustedLocationsModifiable -join "; ")
                    }

                    $AllResults += $TrustedLocation
                }
            }
        }

        if ($TrustedLocationSettings) {
            if ($Vulnerable) {
                $SummaryList += "At least one Office application appears to be configured with one or more modifiable Trusted Locations."
            }
            else {
                $SummaryList += "No Office application appears to be configured with a modifiable Trusted Location."
            }
        }
        else {
            $SummaryList += "No Trusted Location setting found. Microsoft Office is likely not installed on this computer."
        }

        $CheckResult = New-Object -TypeName PSObject
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Result" -Value $AllResults
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Severity" -Value $(if ($Vulnerable) { $BaseSeverity } else { $script:SeverityLevel::None })
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Summary" -Value ($SummaryList -join " ")
        $CheckResult
    }
}

function Invoke-DeviceInstallationRestrictionCheck {
    <#
    .SYNOPSIS
    Check whether device installation restrictions are enforced.

    Author: @itm4n
    License: BSD 3-Clause

    .DESCRIPTION
    This cmdlet retrieves the list of policies that define device installation restrictions, and determines whether device setup classes are denied. If not, an attacker with physical access would likely be able to compromise the host by emulating a USB device with a known vulnerable PnP driver. This check is rather basic and does not cover all possible cases. Therefore, manual analysis and testing is still required. Another aspect checked by this cmdlet is whether the script is run in "Console" mode
    #>

    [CmdletBinding()]
    param (
        [UInt32] $BaseSeverity
    )

    begin {
        $DenyPolicies = @("DenyDeviceClasses", "DenyDeviceIDs", "DenyInstanceIDs", "DenyRemovableDevices", "DenyUnspecified")
        $DeviceClasses = @("USBDevice", "Audio", "CDCPorts", "CDCModem", "CDCNet", "HID", "ImageVideo", "Printer", "MassStorage", "Hub", "SmartCard", "Bluetooth")
        $DeviceInstallationRestriction = Get-DeviceInstallationRestriction
    }

    process {

        $Severity = $script:SeverityLevel::None
        $SummaryList = @()

        $NoDenyPolicyEnabled = $true
        $DenyDeviceClassesPolicy = $null
        foreach ($DenyPolicy in $DenyPolicies) {
            $Policy = $DeviceInstallationRestriction | Where-Object { $_.Name -eq $DenyPolicy }
            if ($Policy.State -eq "Enabled") {
                $NoDenyPolicyEnabled = $false
                if ($Policy.Name -eq "DenyDeviceClasses") {
                    $DenyDeviceClassesPolicy = $Policy
                }
            }
        }

        $DeviceClassesNotBlocked = $DeviceClasses

        if ($NoDenyPolicyEnabled) {
            $SummaryList += "No Deny policy is defined."
            $Severity = $BaseSeverity
        }
        else {
            if ($null -ne $DenyDeviceClassesPolicy) {
                $SummaryList += "A policy prevents the installation of devices that match certain device setup classes."
                $DeviceClassesNotBlocked = @()
                foreach ($Class in $DeviceClasses) {
                    if ($DenyDeviceClassesPolicy.Options['List'] -notcontains $Class) {
                        $DeviceClassesNotBlocked += $Class
                    }
                }
                if ($DeviceClassesNotBlocked.Count -eq $DeviceClasses.Count) {
                    $SummaryList += "All classes are blocked."
                }
                else {
                    $Severity = $BaseSeverity
                    $SummaryList += "The following classes are not blocked: $($DeviceClassesNotBlocked -join ", ")."
                }
            }
            else {
                $Severity = $BaseSeverity
                $SummaryList += "At least one Deny policy is defined, but not the one based on device setup classes. The computer is likely vulnerable."
            }
        }

        if ($Severity -ne $script:SeverityLevel::None) {
            if ($env:SESSIONNAME -eq "Console") {
                $Severity = $script:SeverityLevel::High
                $SummaryList += "The current session is the 'Console' session. Exploitation is likely, but further analysis or testing is required."
            }
            else {
                $SummaryList += "The current session is not the 'Console' session. Exploitation is less likely."
            }
        }

        $Results = @()
        $DeviceInstallationRestriction | ForEach-Object {
            $Result = $_ | Select-Object -Property "Name","DisplayName","State"
            if ($null -ne $_.Options['List']) {
                $Result | Add-Member -MemberType "NoteProperty" -Name "List" -Value ($_.Options['List'] -join ", ")
            }
            $Results += $Result
        }

        $CheckResult = New-Object -TypeName PSObject
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Result" -Value $Results
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Severity" -Value $Severity
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Summary" -Value ($SummaryList -join " ")
        $CheckResult
    }
}

function Invoke-BootManagerRevocationCheck {
    <#
    .SYNOPSIS
    Check whether the KB5025885 remediation - Windows Boot Manager revocations for Secure Boot (CVE-2023-24932) - is fully applied.

    Author: @itm4n
    Credit: @garatc
    License: BSD 3-Clause

    .DESCRIPTION
    This cmdlet retrieves various system information to determine whether the KB5025885 remediation was fully applied. It should be noted that it has a significant limitation. It is assumed that the script is executed in the context of a low-privileged user, but reading Secure Boot UEFI information requires administrator privileges. To address this issue, the script retrieves the Secure Boot UEFI configuration indirectly through TPM event logs, which means that the computer must be equipped with such a module (see Notes). Therefore, this check should work on workstations, but will likely not be supported on servers.

    .EXAMPLE
    PS C:\> Invoke-BootManagerRevocationCheck

    MachineRole                              : Workstation
    WindowsVersion                           : 10.0.26300.10253
    UEFI                                     : True
    SecureBoot                               : True
    TpmPresent                               : True
    UEFICA2023Status                         : Updated
    MicrosoftCorpKEK2023Present              : True
    MicrosoftUEFI2023Present                 : True
    MicrosoftOptionROMUEFI2023Present        : True
    MicrosoftWindowsUEFI2023Present          : True
    MicrosoftWindowsProductionPCA2011Revoked : True
    SecureVersionNumber                      : 12.0
    RemediationApplicable                    : True
    RemediationCheckSupported                : True
    RemediationComplete                      : True

    .NOTES
    The Secure Boot UEFI information can be obtained through the 'Get-SecureBootUEFI' cmdlet, granted that it is invoked with local administrator privileges. However, if the computer is equipped with a TPM, it was found that Secure Boot information can be obtained indirectly by reading the TPM's PCR7 events from the Windows Boot Configuration Logs (WBCL), which are copied to a user-readable registry key. This technique was found by @garatc (see https://github.com/garatc/Check-SecureBootSVN).

    .LINK
    https://support.microsoft.com/en-us/servicing/os/windows/2023/03/how-to-manage-the-windows-boot-manager-revocations-for-secure-boot-changes-associated-with-cve-2023#bkmk_install

    .LINK
    https://github.com/gwblok/garytown/blob/master/BlackLotusKB5025885/Test-BlackLotusKB5025885Compliance.ps1

    .LINK
    https://neodyme.io/en/blog/bitlocker_screwed_without_a_screwdriver/

    .LINK
    https://www.intrinsec.com/en/contournement-bitlocker-la-realite-des-downgrade-attacks/

    .LINK
    https://github.com/andigandhi/bitpixie

    .LINK
    https://github.com/garatc/BitUnlocker
    #>

    [CmdletBinding()]
    param (
        [UInt32] $BaseSeverity
    )

    begin {
        $WbclRegKey = "HKLM\SYSTEM\CurrentControlSet\Control\IntegrityServices"
        $SecureBootServicingRegKey = "HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\Servicing"

        $Config = New-Object -TypeName PSObject
        $Severity = $BaseSeverity
        $SummaryList = @()

        $RemediationApplicable = $false
        $RemediationCheckSupported = $false
        $RemediationComplete = $false
    }

    process {
        $MachineRole = Get-MachineRole
        $Uefi = Get-UEFIStatus
        $SecureBoot = Get-SecureBootStatus
        $OsVersion = Get-WindowsVersionFromRegistry
        $TpmInfo = Get-TpmDeviceInformation

        $Config | Add-Member -MemberType "NoteProperty" -Name "MachineRole" -Value $MachineRole.Role
        $Config | Add-Member -MemberType "NoteProperty" -Name "WindowsVersion" -Value "$($OsVersion.Major).$($OsVersion.Minor).$($OsVersion.Build).$($OsVersion.UBR)"
        $Config | Add-Member -MemberType "NoteProperty" -Name "UEFI" -Value $Uefi.Status
        $Config | Add-Member -MemberType "NoteProperty" -Name "SecureBoot" -Value $([UInt32] $SecureBoot.Data -gt 0)
        $Config | Add-Member -MemberType "NoteProperty" -Name "TpmPresent" -Value $TpmInfo.TpmPresent

        if (-not $Uefi.Status) {
            $Severity = $script:SeverityLevel::None
            $SummaryList += "BIOS mode is not UEFI. The remediation is not applicable."
            return
        }

        if ([UInt32] $SecureBoot.Data -lt 1) {
            $Severity = $script:SeverityLevel::None
            $SummaryList += "Secure Boot is not enabled. The remediation is not applicable."
            return
        }

        $BuildNumber = [UInt32] $OsVersion.Build
        $UBR = [UInt32] $OsVersion.UBR

        if ($BuildNumber -lt 26300) {
            $JulyPatch = @('19045.4651', '22621.3880', '22631.3880', '26100.1150', '26120.1', '26200.1')
            $MatchedPatch = $JulyPatch | Where-Object { [UInt32] $_.Split(".")[0] -eq $BuildNumber } | Select-Object -First 1
            if (($null -eq $MatchedPatch) -or ($UBR -lt [UInt32] $MatchedPatch.Split(".")[1])){
                $Severity = $script:SeverityLevel::None
                $SummaryList += "Windows version $($OsVersion.Major).$($OsVersion.Minor).$($BuildNumber).$($UBR) is not supported. The remediation is not applicable."
                return
            }
        }

        $RemediationApplicable = $true

        if (-not $TpmInfo.TpmPresent) {
            $Severity = $script:SeverityLevel::None
            $SummaryList += "This computer does not have a TPM. This check requires the presence of a TPM to retrieve the UEFI configuration through Windows Boot Configuration Logs (WBCL)."
            return
        }

        $WbclRegProperty = Get-ItemProperty -Path "registry::$($WbclRegKey)" -Name "WBCL" -ErrorAction SilentlyContinue
        if (-not $WbclRegProperty) {
            Write-Warning "Failed to read $($WbclRegKey) -> WBCL."
            $Severity = $script:SeverityLevel::None
            $SummaryList += "Failed to read $($WbclRegKey) -> WBCL."
            return
        }

        $WbclLogBytes = $WbclRegProperty."WBCL"

        try {
            $SecureBootEvents = Read-TCGLogSecureBootEvent -LogBytes $WbclLogBytes
        }
        catch {
            Write-Warning "Failed to parse Windows Boot Configuration Logs (WBCL): $($_)"
            $Severity = $script:SeverityLevel::None
            $SummaryList += "Failed to parse Windows Boot Configuration Logs (WBCL)."
            return
        }

        $RemediationCheckSupported = $true

        # ==============================================================================
        # Install Secure Boot 2023 certificates.
        # ==============================================================================

        $UEFICA2023Status = (Get-ItemProperty -Path "registry::$($SecureBootServicingRegKey)" -Name "UEFICA2023Status" -ErrorAction SilentlyContinue)."UEFICA2023Status"

        $Config | Add-Member -MemberType "NoteProperty" -Name "UEFICA2023Status" -Value $UEFICA2023Status

        $CAMicrosoftCorpKEK2023 = $false
        $CAMicrosoftUEFI2023 = $false
        $CAMicrosoftOptionROMUEFI2023 = $false
        $CAWindowsUEFI2023 = $false

        $KEKEntries = $SecureBootEvents | Where-Object { $_.VariableName -eq 'kek' } | Select-Object -ExpandProperty "VariableData"
        foreach ($KEKEntry in $KEKEntries) {
            if ($KEKEntry.SignatureType -ne "EFI_CERT_X509_GUID") { continue }
            if ($KEKEntry.Signature.SignatureData.Subject -match "Microsoft Corporation KEK 2K CA 2023") {
                $CAMicrosoftCorpKEK2023 = $true
            }
        }

        $Config | Add-Member -MemberType "NoteProperty" -Name "MicrosoftCorpKEK2023Present" -Value $CAMicrosoftCorpKEK2023

        $DBEntries = $SecureBootEvents | Where-Object { $_.VariableName -eq 'db' } | Select-Object -ExpandProperty "VariableData"
        foreach ($DBEntry in $DBEntries) {
            if ($DBEntry.SignatureType -ne "EFI_CERT_X509_GUID") { continue }
            if ($DBEntry.Signature.SignatureData.Subject -match "Microsoft UEFI CA 2023") {
                $CAMicrosoftUEFI2023 = $true
            } elseif ($DBEntry.Signature.SignatureData.Subject -match "Microsoft Option ROM UEFI CA 2023") {
                $CAMicrosoftOptionROMUEFI2023 = $true
            } elseif ($DBEntry.Signature.SignatureData.Subject -match "Windows UEFI CA 2023") {
                $CAWindowsUEFI2023 = $true
            }
        }

        $Config | Add-Member -MemberType "NoteProperty" -Name "MicrosoftUEFI2023Present" -Value $CAMicrosoftUEFI2023
        $Config | Add-Member -MemberType "NoteProperty" -Name "MicrosoftOptionROMUEFI2023Present" -Value $CAMicrosoftOptionROMUEFI2023
        $Config | Add-Member -MemberType "NoteProperty" -Name "MicrosoftWindowsUEFI2023Present" -Value $CAWindowsUEFI2023

        if (($UEFICA2023Status -eq "Updated") -and $CAMicrosoftCorpKEK2023 -and $CAMicrosoftUEFI2023 -and $CAMicrosoftOptionROMUEFI2023 -and $CAWindowsUEFI2023) {
            $SecureBoot2023CertificatesInstalled = $true
            $SummaryList += "Secure Boot 2023 certificates are installed."
        }
        else {
            $SummaryList += "Secure Boot 2023 certificates do not appear to be installed."
        }

        # ==============================================================================
        # Add Windows Production PCA 2011 certificate to the Secure Boot UEFI Forbidden
        # List (DBX).
        # ==============================================================================

        $CAMicrosoftWindowsProductionPCA2011Revoked = $false

        $DBXEntries = $SecureBootEvents | Where-Object { $_.VariableName -eq 'dbx' } | Select-Object -ExpandProperty "VariableData"
        foreach ($DBXEntry in $DBXEntries) {
            if ($DBXEntry.SignatureType -ne "EFI_CERT_X509_GUID") { continue }
            if ($DBXEntry.Signature.SignatureData.Subject -match "Microsoft Windows Production PCA 2011") {
                $CAMicrosoftWindowsProductionPCA2011Revoked = $true
                break
            }
        }

        $Config | Add-Member -MemberType "NoteProperty" -Name "MicrosoftWindowsProductionPCA2011Revoked" -Value $CAMicrosoftWindowsProductionPCA2011Revoked

        if ($CAMicrosoftWindowsProductionPCA2011Revoked) {
            $SummaryList += "Microsoft CA 2011 certificate is revoked."
        }
        else {
            $SummaryList += "Microsoft CA 2011 certificate is not revoked."
        }

        # ==============================================================================
        # Push Secure Version Number to UEFI DBX.
        # ==============================================================================

        $UefiSvn = $null

        foreach ($DBXEntry in $DBXEntries) {
            if ($DBXEntry.SignatureType -ne "EFI_CERT_SHA256_GUID") { continue }
            foreach ($SignatureEntry in $DBXEntry.Signature) {
                if ($SignatureEntry.SignatureData.StartsWith("01612B139DD5598843AB1C185C3CB2EB92")) {
                    $UefiMajorHex = $SignatureEntry.SignatureData.Substring(36, 4)
                    $UefiMinorHex = $SignatureEntry.SignatureData.Substring(40, 4)
                    $UefiMajor = [Convert]::ToInt32($UefiMajorHex, 16)
                    $UefiMinor = [Convert]::ToInt32($UefiMinorHex, 16)
                    $UefiSvn = [Version]::New($UefiMajor, $UefiMinor)
                }
            }
        }

        $Config | Add-Member -MemberType "NoteProperty" -Name "SecureVersionNumber" -Value $(if ($UefiSvn) { $UefiSvn } else { "(null)" })

        if ($UefiSvn) {
            $SummaryList += "A Secure Version Number (SVN) was found in the UEFI DBX."
        }
        else {
            $SummaryList += "No Secure Version Number (SVN) was found in the UEFI DBX."
        }

        # ==============================================================================
        # Check all remediation steps.
        # ==============================================================================

        if ($SecureBoot2023CertificatesInstalled -and $CAMicrosoftWindowsProductionPCA2011Revoked -and $UefiSvn) {
            $RemediationComplete = $true
            $SummaryList += "The KB5025885 remediation is complete."
        }
        else {
            $SummaryList += "The KB5025885 remediation is incomplete."
        }

        if ($RemediationComplete) {
            $Severity = $script:SeverityLevel::None
        }
        else {
            if ($MachineRole.Role -eq "Workstation") {
                $Severity = $script:SeverityLevel::High
                $SummaryList += "An attacker with physical access may bypass Secure Boot, and potentially BitLocker Full Drive Encryption, with a Boot Manager downgrade attack (bitpixie, BitUnlocker)."
            }
            else {
                $Severity = $Severity = $script:SeverityLevel::Medium
                $SummaryList += "An attacker with administrator access may achieve persistence by downgrading the Windows Boot Manager."
            }
        }
    }

    end {
        $Config | Add-Member -MemberType "NoteProperty" -Name "RemediationApplicable" -Value $RemediationApplicable
        if ($RemediationApplicable) {
            $Config | Add-Member -MemberType "NoteProperty" -Name "RemediationCheckSupported" -Value $RemediationCheckSupported
            if ($RemediationCheckSupported) {
                $Config | Add-Member -MemberType "NoteProperty" -Name "RemediationComplete" -Value $RemediationComplete
            }
            else {
                $Config | Add-Member -MemberType "NoteProperty" -Name "RemediationComplete" -Value "(unknown)"
            }
        }

        $CheckResult = New-Object -TypeName PSObject
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Result" -Value $Config
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Severity" -Value $Severity
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Summary" -Value ($SummaryList -join " ")
        $CheckResult
    }
}