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