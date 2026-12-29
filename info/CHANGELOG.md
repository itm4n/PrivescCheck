# Changelog

## 2026-12-29

### Added

- Add a summary to a few checks (work in progress).

### Fixed

- Fix a potential race condition issue in COM enumeration.

## 2026-12-28

### Modified

- Split hardening check file into two files: "System" and "User".
- Adjust severity level assessment in KB5025885 check.

## 2026-12-27

### Added

- Add a check for KB5025885 - Windows Boot Manager revocations for Secure Boot (CVE-2023-24932).
- Add a summary to a few checks (work in progress).

### Modified

- Credential Guard check now reports Windows edition support (feature supported only on Enterprise and Education editions).

## 2026-12-24

### Modified

- Improve Microsoft Office hardening checks.

## 2026-12-23

### Fixed

- Fix logic issue in Office Trusted Locations check (issues #92 and #94).

## 2026-11-26

### Fixed

- Fix logic issue in Office macro configuration check.

## 2026-11-21

### Added

- Add a summary to a few checks (work in progress).

### Fixed

- Fix handling of checks that are not found in Invoke-Check.
- Fix handling of checks in Invoke-Check to allow multiple standalone executions within the same PowerShell session.
- Fix handling of COM objects with a null handler in COM image permission check.

## 2026-10-26

### Modified

- Rename check for services with known phantom DLL.

## 2026-09-11

### Modified

- Improve output check result clarity (remove mentions "not vulnerable").

### Fixed

- Fix script loader.

## 2026-09-27

### Added

- Add a 'Summary' attribute to a check's result to provide further explanations. This attribute is only rendered in TXT and HTML reports for now.

### Modified

- Randomize encryption key for each module and store it in the output blob.

### Fixed

- Fix incorrect random number generation.

## 2026-09-26

### Added

- Add a helper function to get the configuration and status of the Terminal Server.
- Add a check for Terminal Server Plug and Play redirection.
- Add a helper to enumeration device installation restriction policies.
- Add a check for device installation restrictions.

## 2026-09-21

### Added

- Add a 'Stats' switch to generate a CSV file with execution times for each check.
- Add 'FilePath' option to specify output file name or directory.
- Add progress status information to 'Invoke-ProgramDataPermissionCheck'.

### Modified

- Refactor main 'Report' option to specify output file formats instead of file path, and mark option 'Format' as deprecated.

### Fixed

- Implement better error handling for 'Resolve-CommandLine'.
- Add exception handling to 'Convert-DateToString'.

## 2026-09-12

### Added

- Add a check to enumerate system services that can be restarted by unprivileged users.

## 2026-09-02

### Modified

- Set output file encoding to "unicode" explicitly rather than relying on the OS decision.
- Modify build script to add an option for reusing the encryption key across runs.

## 2026-09-01

### Added

- Add a check to enumerate known vulnerable drivers that are not blocked.

## 2026-08-29

### Modified

- Refactor Main.ps1 completely, clean up things, and allow checks to be run fully standalone (for easier testing during development).
- Improve performance of the known vulnerable driver check by caching the known vulnerable driver sample list in memory.
- Refactor and clean up Main.ps1 completely.

### Fixed

- Fix an issue in the "exploitable leaked handle" check where NtQueryObject would hang when querying certain device file objects.

## 2026-08-28

### Added

- Add a function in the build script to retrieve the LOL driver database in JSON format (instead of CSV).
- Add information about signing certificates to the LOL driver list embedded into the script.

### Modified

- Update build script to handle LOL driver database in JSON format instead of CSV.
- Update the Get-KnownVulnerableKernelDriver helper function to handle the updated LOL driver list structure.
- Update the Invoke-VulnerableDriverCheck function according to the changes made to Get-KnownVulnerableKernelDriver.

## 2026-08-22

### Added

- Add a function for parsing the local driver code integrity policy (file containing the driver block list).

## 2026-07-02

### Added

- Add a function for calculating the Authenticode hash of a PE file.
- Add Authenticode hash handling in vulnerable driver check.

### Modified

- Set handle leak check as "risky".

### Fixed

- Fix incorrect error handling in build script.

## 2026-06-27

### Added

- Add a check for extended service registry setting permissions.

### Modified

- Add start and stop access rights to third-party service enumeration.

## 2026-05-16

### Fixed

- Add TPM vendor ID "VMW" (VMWare) to Get-TpmDeviceType (issue #86).

## 2026-05-01

### Added

- Add check for CVE-2026-26128 (SMB signing required for loopback connections) in SMB server configuration.

## 2026-04-29

### Modified

- Split core reflection code in separate files.
- Update build script and profiles.
- Split misc checks into multiple files.
- Reorganize code of main file.

### Fixed

- Handle DOS paths starting with "\\?\" in COM image file permission check to avoid "illegal characters in path" exceptions (issue #82).

## 2026-04-25

### Modified

- Added check for "RunAsPPLBoot" registry value, in addition to "RunAsPPL".

## 2026-04-16

### Fixed

- Added TPM vendor IDs to fix improper TPM type resolution (issue #86).
- Properly set "Vulnerable" flag in BitLocker check (issue #87).

## 2026-04-10

### Modified

- Implemented a better alternative for "Invoke-Expression" when testing modules in the build script + better error handling.

## 2026-04-05

### Added

- Add AES encryption on top of GZIP compression to scramble the output script.

## 2026-03-28

### Added

- Add a wrapper for the FVE API to get the status of a BitLocker drive.

### Modified

- Refactor the BitLocker check to get its actual status on the system drive and thus resolve false positives (issue #84).

### Fixed

- Attempt to handle exceptions thrown by Get-MpPreference (issue #83).

## 2026-01-30

### Added

- Add progress status to process and thread permission check.

### Fixed

- Replace Get-EventLog with Get-WinEvent to avoid unhandled errors generated by the former.

## 2026-01-29

### Added

- Add a helper function for enumerating Microsoft Office Trust Center security settings.
- Add a check for Microsoft Office macro execution settings.
- Add a check for Microsoft Office Protected View settings.
- Add a check for Microsoft Office Trusted Locations.

## 2026-01-28

### Added

- Check for MDE onboarding status and configuration.
- AppLocker policy enumeration from the filesystem (rules deployed through Intune).

## 2026-01-21

### Added

- Add a check for SCOM agent "Run As" accounts (using the event logs).

## 2026-01-14

### Fixed

- Missing Write-Progress statements causing progress overlay to not be cleaned up after certain checks.

## 2025-12-25

### Added

- Attempt to determine private key file path when enumerating machine and user personal certificates (issue #77).
- Check for whitelisted MSI packages with potentially interesting custom actions (issue #76).

### Modified

- Add progress status to known vulnerable driver enumeration.
- Add progress status to service permission check.
- Add progress status to service image permission check.

## 2025-12-24

### Added

- Add helper function to enumerate machine and user personal certificates.
- Add check to enumerate machine and user personal certificates (see issue #77).

## 2025-12-14

### Fixed

- False positive in IPv6 configuration check.
- Improved handling of AppId and TypeLibId values when enumerating COM, so that parsing errors are properly handled and reported with warning messages (issue #78).
- Errors caused by EDR denying access to the WMI object database file are now properly handled (issue #81).
- Check TPM Core Provisioning procedure existence before trying to call them to avoid unexpected exceptions (issue #80).

## 2025-11-19

### Fixed

- Incorrect severity level in root folder permission check when there is a single vulnerable folder (see issue #79).

## 2025-11-09

### Removed

- Point and Print exploit PoC moved to a dedicated repository.

## 2025-11-08

### Added

- Add progress status to COM registry permission check and COM server image permission check.
- Add progress status to application permission check and root folder permission check.

### Modified

- Changed type of COM class checks from "Base" to "Extended".

## 2025-11-01

### Removed

- Multithreading was removed as it caused issues with certain security products.

## 2025-10-07

### Fixed

- Improper handling of empty command lines in 'Resolve-CommandLine' (see issue #74).

### Modified

- Standardized check output so that all checks return a "raw output" and a "severity" level, even info checks.
- In 'Invoke-NamedPipePermissionCheck', exclude named pipes owned by the current user.

## 2025-10-06

### Modified

- Automated build workflow + Changelog generation

## 2025-09-03

### Fixed

- Missing include in "PointAndPrint.ps1" build process (see issue #73).

## 2025-09-01

### Fixed

- Improper handling of null data in 'Set-CachedData'.

## 2025-08-30

### Added

- Dedicated helper function for retrieving Credential Guard configuration and status.

## 2025-08-28

### Modified

- Transition from manual release to automated release using GitHub Actions.

## 2025-08-26

### Modified

- Standardize the build process with build profiles stored in a separate JSON file.
- Add the possibility to set an arbitrary seed for Get-Random in order to generate reproducible builds.

## 2025-08-25

### Added

- Add helpers for handling cached data rather than handling the cache manually in every helper where it's required.
- Add cache entry for installed applications.
- Add a dedicated "data" folder for storing... data.

### Modified

- Rewrite installed application enumeration helper to collect more data, and especially the application version, where possible.
- Split the installed application check into two separate checks, one for Microsoft products, and the other for third-party apps.
- Improve check naming, and sort output based on category and then name.

### Removed

- Remove useless warning messages printed when enumerating COM objects from the registry.

## 2025-08-19

### Added

- Check for named Kernel devices with a DACL that grants write access to low-privileged users.
- Check for DPAPI master key files.
- Check for NTLM downgrade attacks.

### Modified

- Rewrite of the DPAPI credential file enumeration check (based on the one implemented in WinPEAS).
- Rewrite of the named pipe permission check.
- Changed MSI custom action check type from "Extended" to "Experimental". This effectively removes it for standard scans because it is not longer relevant. It could be removed entirely in a future release.

## 2025-08-18

### Added

- Wrapper cmdlet for enumerating object directories.
- Wrapper cmdlet for resolving symbolic link objects.

## 2025-08-17

### Added

- Check for BIOS release date (<180 days).

### Fixed

- Get-HotFix could hang indefinitely. This was addressed by implementing a wrapper with a timeout.

## 2025-08-16

### Added

- Check for ClickOnce trust prompt behavior (especially the 'Internet' zone).

## 2025-06-28

### Fixed

- Fix an improper handling of process and thread permissions (see issue #71).

## 2025-06-11

### Added

- Check for Symantec Account Connectivity Credentials (ACCs)

## 2025-03-05

### Added

- Check for scheduled tasks configured with hardcoded credentials.
- Helper function for converting an account name to an SID.
- Check for services configured with hardcoded credentials.

## 2025-03-04

### Added

- Make table in HTML report interactive.

## 2025-02-25

### Added

- Function for checking scheduled task permissions.

### Modified

- The helper 'Get-ObjectAccessRight' was updated to handle scheduled task objects.
- Improved error handling when opening kernel object handles.

### Fixed

- The helper 'Get-ObjectAccessRight' helper did not check for invalid handles, which resulted in undefined behaviors.

## 2025-02-19

### Modified

- Update existing scheduled task checks so that they use the new helper 'Get-RegisteredScheduledTask'.

### Removed

- Previous helper ('Get-ScheduledTaskList') for enumerating scheduled tasks was removed.

## 2025-02-18

### Added

- Wrapper for converting an SDDL to a security descriptor object.
- Helper for obtaining security information about a registered scheduled task.
- New helper for obtaining information about registered scheduled tasks.

### Modified

- Update 'Get-ScheduledTaskList' to include hidden tasks.

## 2025-02-15

### Added

- Check for VNC server passwords.
- Check for IPv6 configuration.
- Check for Credential Delegation.

## 2025-02-13

### Added

- PowerShell security feature check.

### Removed

- PowerShell execution policy check.
- PowerShell Transcription check.

## 2025-01-10

### Added

- Helper function for enumerating all processes and threads.
- Check for process and thread permissions.

### Changed

- Merge and refactor hive file permission checks (CVE-2021-36934).

## 2025-01-09

### Changed

- Rename helper function 'Get-ModificationRight' to 'Get-ObjectAccessRight', and make it even more generic so that it can be used to check any access right, not just modification rights (which is still the default).
- The helper function 'Get-ObjectAccessRight' now handles access right checks for the Service Control Manager.

### Removed

- The cmdlet 'Get-ModifiableService' was replaced by the more generic helper function 'Get-ModificationRight'.
- The helper function 'Convert-NameToSid' embedded within 'Get-ModificationRight' was removed as it is no longer needed.
- The helper function 'Get-ModifiableRegistryPath' was replaced by 'Get-ObjectAccessRight'.
- The helper function 'Test-ServiceDiscretionaryAccessControlList' was replaced by 'Get-ObjectAccessRight'.
- The helper function 'Get-ServiceDiscretionaryAccessControlList' was replaced by 'Get-ObjectAccessRight'.
- The helper function 'Convert-SidStringToSid' is not used and was therefore removed.

## 2025-01-08

### Added

- Wrapper function for querying an object's security information in a generic way.
- Implement a generic way of analyzing an object's DACL.

### Changed

- Refactor file, directory, registry key ACL check.

## 2025-01-06

### Changed

- Add multithreading to root folder permissions check.
- Update check result output (and include execution time).
- Add check type information to check banner (console output).

## 2025-01-04

### Added

- Add a Windows API wrapper ('Get-ServiceStatus') for querying a service's status.

### Changed

- Replaced use of 'Get-Service' for obtaining a service's current status with the new wrapper cmdlet 'Get-ServiceStatus'.

## 2025-01-01

### Changed

- Refactor service access and DACL check, and merge Service Control Manager check.

## 2024-12-31

### Changed

- Improve standard Windows error handling (using a dedicated 'Format-Error' helper function).

## 2024-12-28

### Added

- Add a helper function for opening services.

### Changed

- Add multithreading to application file permissions check.
- Refactor application folder enumeration.

## 2024-12-27

### Added

- Support for multithreading.

### Changed

- Add multithreading to COM class registry path permission check.
- Add multithreading to COM class image file permission check.
- Add multithreading to MSI enumeration.

## 2024-12-25

### Added

- Benchmark option to measure the time taken by each check.

## 2024-12-24

### Added

- Check for the configuration of the default local administrator account.
- Helper function to obtain information about local user accounts.

### Changed

- Check "Invoke-StartupApplicationPermissionCheck" refactored to remove duplicate code.
- Helper functions "Get-UnquotedPath" and "Get-ExploitableUnquotedPath" merged and refactored.

### Removed

- Helper function "Test-IsKnownService" (replaced by "Resolve-CommandLine" + "Test-IsMicrosoftFile").

## 2024-12-06

### Added

- Check for name resolution protocol configuration.

## 2024-12-05

### Added

- Helper function for collecting information about firewall profiles.
- Check for disabled firewall on each network profile.
- Check for registered AMSI providers.

## 2024-11-27

### Changed

- The web proxy auto-configuration check was refactored to include WPAD settings.

## 2024-11-21

### Added

- New wrapper cmdlets for obtaining (Azure) domain information.

### Changed

- The "Test-IsDomainJoined" cmdlet was modified so that it now relies on (Azure) domain information, which is more reliable than "NetWkstaGetInfo".

### Removed

- The wrapper cmdlet for "NetWkstaGetInfo" was removed since it's no longer used.

## 2024-11-19

### Added

- The "Server SPN target name validation level" is now reported in the SMB configuration check.

## 2024-11-06

### Added

- New wrapper cmdlet for the GetFirmwareType API.
- New helper cmdlet "Get-SystemInformation" for collecting system information.

### Changed

- The system information check is now enriched with the data returned by the new "Get-SystemInformation" helper function.
- The cmdlet "Get-UEFIStatus" now uses the new "Get-FirmwareType" helper function.

## 2024-10-31

### Added

- Check for TPM device information. The aim is to provide the same information as the output of the command 'TpmTool.exe GetDeviceInformation' in the form of a PowerShell object.

### Changed

- Update BitLocker check to adapt severity and description based on the presence of a TPM (and its type).

## 2024-10-30

### Changed

- Update Point and Print configuration check to be more accurate.

## 2024-09-22

### Added

- Check for 'DisableLUAInRepair' registry value which disables the UAC prompt for Windows Installer repair actions.

## 2024-06-29

### Added

- Check for permissions of folders located at the root of a 'fixed' drive.

## 2024-06-26

### Changed

- Complete refactoring of the helper function Get-ModifiablePath.

## 2024-06-25

### Added

- Check for COM servers with a missing module.

### Changed

- Reintroduce the leaked handle check.
- Handle service image path as a command line to prevent false positives when checking file permissions.

## 2024-06-24

### Added

- Check for COM registry permissions.
- Helper function for resolving module paths.
- Check for COM module file permissions.
- Check for COM ghost DLLs.

## 2024-06-22

### Added

- Check for user privileges granted through GPOs.

### Changed

- LAPS check performed only if machine is domain-joined.
- Domain membership tested using the Windows API NetWkstaGetInfo rather than the registry.
- Asset files used when "building" the script can now be cached.
- Check list saved in separate file and embedded in script at build time.

## 2024-06-20

### Fixed

- Improper sorting of NAA credential occurrences resulting in data loss.

## 2024-06-11

### Added

- SMB server and client configuration check (SMBv1, signing)

## 2024-06-10

### Added

- List Windows Defender Exploit Guard ASR rules.

### Changed

- Defender exclusions can now be obtained through event logs as well.

## 2024-06-02

### Removed

- Last startup time using tick count.
- Redundant startup application info check
- Redundant hotfix info check
- Redundant service unquoted path info check

## 2024-06-01

### Added

- Check have an addition attribute named "Risky", that allows them to be disabled when there is a high risk of triggering EDR.
- Registry key paths and values are now returned in the output of the Point and Print check.

### Changed

- Checks now have a "Type" (Base, Extended, Audit, Experimental), rather than multiple boolean flags.
- Rework the README, and provide additional information regarding check types.
- Rework the output of the MSI Custom Actions check to make it more readable.

### Fixed

- Prevent system folders from being returned when obtaining a list of installed applications.

## 2024-05-28

### Added

- Check for PowerShell execution policy enforced with GPO.

## 2024-05-27

### Added

- Check for SCCM cache folders.
- Check for hard coded credentials in the SCCM cache folders.
- Check for proxy auto config URL (proxy.pac)

### Removed

- The previous version of the SCCM cache folder check was pretty much useless, so it was removed.

## 2024-05-24

### Added

- Check to report whether an AppLocker policy is enforced.

## 2024-05-23

### Fixed

- False negative in WSUS check when Windows Update features are turned off.

## 2024-03-11

### Added

- Check for dangerous default file extension associations (e.g. '.bat').

## 2024-03-06

### Fixed

- Windows update history is no longer obtained through the registry. This method was not reliable enough.
- Errors were not properly handled during third-party kernel enumeration.

## 2024-03-05

### Changed

- Add test ID to output CSV file.

## 2024-02-20

### Updated

- In the LAPS check, the configuration of both LAPS legacy and LAPSv2 is now enumerated.

## 2023-12-25

### Added

- Check for cached MSI files that run potentially unsafe Custom Actions.

## 2023-12-19

### Added

- Check for AppLocker rules that can be exploited to execute arbitrary code.

### Fixed

- Removed code analyzer decorators because they are not compatible with PSv2.

## 2023-12-07

### Changed

- Complete refactor of the Credential Guard check to remove the dependency on the Get-ComputerInfo cmdlet, which is only available in PS > v5.1. Instead, the WMI database is directly queried, in addition to the registry settings.
- Added decorators to suppress warnings on unused variables that define Windows structures.

## 2023-12-06

### Fixed

- The Point and Print check now also reports the "InForest" setting, that can be used as an alternative to "ServerList".
- Another attempt at figuring out the vulnerable (Package) Point and Print configurations...

### Changed

- Improved readability of application permissions check by expanding the array of file system rights.

## 2023-12-05

### Fixed

- In the HTML report, all cells containing raw output results are now scrollable.
- Fixed result discrepancies caused by NTFS filesystem redirection when running from a 32-bit PowerShell.

## 2023-12-03

### Added

- Check for SCCM Network Access Account credentials.

### Changed

- Updated build script to create a copy of 'PrivescCheck.ps1' at the root of the project.

## 2023-11-22

### Fixed

- Restored PSv2 compatibility regarding severity level enumeration.

## 2023-09-03

### Changed

- Improved result header.
- Improved BIOS mode + Secure Boot check.
- The modifiable application check now displays a warning when a system folder is detected, rather than searching it recursively.

## 2023-08-20

### Changed

- All the check descriptions were update to follow a more generic phrasing.
- Updated the style of the ASCII and HTML reports.

## 2023-08-19

### Changed

- The BitLocker check now returns something only if the configuration is vulnerable.
- Move AD domain helpers to the global Helper file.
- The LAPS check now returns something only if the configuration is vulnerable.
- The UAC check now returns something only if the configuration is vulnerable.
- Results are now sorted by severity in the short report.
- The Credential Guard check now returns something only if the configuration is vulnerable.
- The AlwaysInstallElevated check was refactored.
- The Point and Print config check was refactored.
- The WLAN profile check was refactored.
- The Airstrike attack check was refactored.
- The Driver Co-installer check now returns something only if the configuration is vulnerable.
- The LSA protection check now returns something only if the configuration is vulnerable.
- The BIOS mode check now returns something only if the configuration is vulnerable.
- The user privilege check now returns only exploitable privileges.

### Removed

- The "compliance" aspect was completely removed.

## 2023-08-14

### Changed

- Reworked the script output using unicode characters.
- Replaced the categories with main techniques from the Mitre Att&ck framework.

### Removed

- Removed the check "types" ("info"/"vuln") as this information was redundant with the severity.

## 2023-08-13

### Fixed

- Fixed a false negative that caused Credential Guard to be reported as not being running. This could occur when Windows enabled it by default because the machine meets all the hardware and software requirements.

## 2023-07-22

### Changed

- Only one hash type is stored for each driver in the LOL drivers database to reduce the size of the final script.

### Fixed

- Fixed an latent issue that could cause module names to overlap in the final script.

## 2023-07-18

### Fixed

- Fixed a regression causing false negatives in `Invoke-ServiceUnquotedPathCheck` (see issue #48).

## 2023-07-10

### Added

- Add a check for vulnerable drivers based on the list provided by loldrivers.io.

### Changed

- Restructure the source code.
- Improved enumeration of leaked handles for better compatibility with PSv2.
- Check random module names with a regex to ensure they contain only a-z letters.

## 2023-07-02

### Changed

- The "build" script now generates random variable names for the modules. To do so, it downloads the word list from the "PyFuscation" project. If it cannot download the list, it falls back to using the filename instead.

## 2023-07-01

### Changed

- The "PrintNightmare" check was fully renamed as "Point and Print configuration", which is more accurate. The code was also completely refactored. The tests that are implemented for the different variants of the exploit should also be more reliable.

## 2023-06-28

### Fixed

- Two of the registry keys in the Point & Print configuration check were incorrect.

## 2023-06-18

### Added

- Updated the BitLocker check to report the startup authentication mode (TPM only, TPM+PIN, etc.).
- A helper function was added to extract the BitLocker status and configuration.

## 2023-05-23

### Added

- The DLL "SprintCSP.dll" was added to the list of phantom DLLs that can be hijacked (service "StorSvc").
- For each phantom DLL, a link to the (original?) source describing its discovery and exploitation is now provided.

### Changed

- A check's compliance result is no longer a Boolean. It is now represented as a String ("True", "False", "N/A").
- In HTML reports, the "Compliance" result is handled similarly to "Severity" levels, using a label.

## 2023-02-18

### Added

- Services > Invoke-ThirdPartyDriverCheck, for enumerating third-party drivers.

## 2023-02-18

### Changed

- Modified the Process access rights enumeration to bypass Cortex AMSI detection (AMSI rule flagging the string "CreateThread" as malicious).
- Changed the configuration of the Vault "cred" and "list" checks to enable them only in "Extended" mode to bypass Cortex behavioral detection.
- Updated the help text of the main Invoke-PrivescCheck cmdlet as suggested in PR #45.

### Fixed

- The WinLogon credential check now ensures that the password values are not empty.

## 2023-01-29

### Fixed

- The info check now shows the correct product name when running on Windows 11.

## 2022-11-07

### Fixed

- Getting the name of a process (based on its PID) could fail when enumerating network endpoints. These errors are now silently ignored.

## 2022-11-06

### Added

- Misc > Invoke-ExploitableLeakedHandlesCheck

### Changed

- Added a cache for user group SIDs and deny SIDs. Deny SIDs in particular caused a significant overhead in Get-ModifiablePath. The performance gain is substantial.
- The dates in the hotfix list are now displayed in ISO format to avoid confusion.

### Fixed

- Get-HotFixList missed some update packages because the regular expression used to browse the registry was incorrect.

## 2022-10-30

### Changed

- The builder now removes all the comments, thus lowering the chance of detection by AMSI.

## 2022-10-02

### Fixed

- Incorrect handling of deny-only groups in file ACL checks.
- Issue with Metasploit caused by the presence of a null byte in the output.

## 2022-08-14

### Changed

- Second try to supporting deny-only SIDs when checking DACLs (Get-ModificationRight).

## 2022-08-07

### Changed

- DACL checking is now done in a dedicated cmdlet (Get-ModificationRight) which can currently handle objects of types "File", "Directory" and "Registry Key".
- The Get-ModifiablePath and Get-ModifiableRegistryPath cmdlets now use the generic Get-ModificationRight cmdlet.
- Deny ACEs are now taken into account when checking DACLs.

## 2022-06-08

### Added

- The value of the 'DisableWindowsUpdateAccess' setting is now reported in the WSUS check.

### Fixed

- System PATH parsing improved to ensure we do not check empty paths

## 2022-04-07

### Added

- Explicit output types where possible

### Changed

- Rewrite the Builder and the Loader
- Rename "Write-PrivescCheckAsciiReport" to "Show-PrivescCheckAsciiReport"

### Removed

- Trailing spaces in the entire code (code cleanup)
- Empty catch blocks

## 2022-03-13

### Added

- Network > Get-WlanProfileList, a helper function that retrieves the list of saved Wi-Fi profiles through the Windows API
- Network > Convert-WlanXmlProfile, a helper function that converts a WLAN XML profile to a custom PS object
- Network > Invoke-AirstrikeAttackCheck, check whether a workstation would be vulnerable to the Airstrike attack

### Changed

- Network > Invoke-WlanProfileCheck, this check now detects potential issues in 802.1x Wi-Fi profiles

## 2022-03-10

### Fixed

- A typo in the Print Nightmare check following the previous code refactoring

## 2022-03-08

### Changed

- Refactored and improved Config > Invoke-PrintNightmareCheck
- Refactored registry key checks

## 2022-02-18

### Added

- Misc > Invoke-UserSessionCheck

## 2022-02-13

### Added

- Config > Invoke-HardenedUNCPathCheck (@mr_mitm, @itm4n)

## 2022-01-13

### Added

- Misc > Invoke-DefenderExclusionCheck

## 2021-09-13

### Added

- Config > Invoke-DriverCoInstallerCheck (@SAERXCIT)

## 2021-08-17

### Added

- Creds > Invoke-HiveFileShadowCopyPermissionCheck (@SAERXCIT)

## 2021-07-23

### Added

- Config > Invoke-PrintNightmareCheck

## 2021-07-09

### Added

- XML output report format

## 2021-06-20

### Added

- Misc > Invoke-NamedPipePermissionCheck (experimental)

## 2021-06-18

### Added

- Network > Invoke-NetworkAdapterCheck

## 2021-06-16

### Added

- Invoke-UserCheck now retrieves more information about the current Token

## 2021-06-13

### Added

- User > Invoke-UserRestrictedSidCheck in case of WRITE RESTRICTED Tokens

### Changed

- Group enumeration is now generic
- All privileges are now listed and the check is now considered "INFO"

## 2021-06-01

### Changed

- Group enumeration is now done using the Windows API

## 2021-05-28

### Added

- A "Build" tool to slightly obfuscate the script

### Changed

- Complete code refactor
- PrivescCheck no longer relies on compiled C# code (back to original PowerUp method)
- Code is now structured and split in "category" files
- LSA Protection and Credential Guard are now separate checks

### Fixed

- Fixed minor bugs

## 2021-04-06

### Added

- Services > Invoke-ServiceControlManagerPermissionCheck

## 2020-10-29

### Added

- Scheduled Tasks > Invoke-ScheduledTaskUnquotedPathCheck

### Changed

- Refactored the report generation feature
- Refactored scheduled tasks check

## 2020-10-28

### Added

- A 'RunIfAdmin' mode. Some checks are now run even if the script is executed as an administrator.
- A severity level for each check

## 2020-10-27

### Added

- Config > Invoke-SccmCacheFolderVulnCheck

## 2020-10-07

### Added

- Additional custom checks can now be added as plugins
- A "silent" mode (only the final vulnerability report is displayed)
- Config > Invoke-SccmCacheFolderCheck
- Some report generation functions (HTML, CSV)

## 2020-10-06

### Added

- Apps > Invoke-ApplicationsOnStartupVulnCheck

## 2020-10-04

### Added

- Credentials > PowerShell History

## 2020-09-13

### Added

- basic vulnerability report

## 2020-09-04

### Added

- Misc > Invoke-EndpointProtectionCheck

## 2020-07-22

### Added

- Fixed a false positive: 'C:' resolves to the current directory
- Fixed a false positive: scheduled tasks running as the current user
- Hardening > Invoke-BitLockerCheck

## 2020-07-17

### Added

- Refactored Main function

## 2020-07-16

### Added

- Helper > Convert-SidToName
- Misc > Invoke-HotfixCheck
- Applications > Invoke-ProgramDataPermissionCheck

## 2020-04-09

### Added

- DLL Hijacking > Invoke-HijackableDllCheck
- Applications > Invoke-ScheduledTasksCheck

## 2020-04-08

### Added

- Misc > Invoke-UserHomeFolderCheck
- Programs > Invoke-StartupApplicationPermissionCheck
- Registry > Invoke-WsusConfigurationCheck
- User > Invoke-UserEnvironmentCheck
- Updated Credentials > Invoke-CredentialFileCheck

## 2020-03-21

### Added

- Handled exception in "Network > Invoke-WlanProfileCheck" when dealing with servers

## 2020-03-12

### Added

- Network > Invoke-WlanProfileCheck

## 2020-02-14

### Added

- Credentials > Invoke-VaultListCredentialCheck

### Changed

- Renamed Credentials > Invoke-CredentialManagerCheck -> Invoke-VaultCredentialCheck

## 2020-02-09

### Added

- Credentials > Invoke-GPPCredentialCheck

## 2020-01-30

### Added

- Credentials > Invoke-CredentialManagerCheck

## 2020-01-29

### Added

- Fixed bug Helper > Get-ModifiablePath (error handling in Split-Path)

## 2020-01-20

### Added

- Fixed bug User > Invoke-UserGroupCheck (don't translate SIDs like "S-1-5.*")

## 2020-01-17

### Added

- Helper > Get-UEFIStatus
- Helper > Get-SecureBootStatus
- Helper > Get-CredentialGuardStatus
- Helper > Get-LsaRunAsPPLStatus
- Registry > Invoke-LsaProtectionsCheck
- Helper > Get-UnattendSensitiveData
- Credentials > Invoke-UnattendFileCredentialCheck

### Changed

- Merged Sensitive Files with Credentials

## 2020-01-16

### Added

- Moved "Invoke-PrivescCheck.ps1" from "Pentest-Tools" to a dedicated repo.
- User > Invoke-UserCheck
- User > Invoke-UserGroupCheck
- User > Invoke-UserPrivilegeCheck
- Services > Invoke-InstalledServiceCheck
- Services > Invoke-ServicePermissionCheck
- Services > Invoke-ServiceRegistryPermissionCheck
- Services > Invoke-ServiceImagePermissionCheck
- Services > Invoke-ServiceUnquotedPathCheck
- Dll Hijacking > Invoke-DllHijackingCheck
- Sensitive Files > Invoke-SamBackupFilesCheck
- Programs > Invoke-InstalledApplicationCheck
- Programs > Invoke-InstalledApplicationPermissionCheck
- Programs > Invoke-RunningProcessCheck
- Credentials > Invoke-WinLogonCredentialCheck
- Credentials > Invoke-CredentialFileCheck
- Registry > Invoke-UserAccountControlCheck
- Registry > Invoke-LapsCheck
- Registry > Invoke-PowershellTranscriptionCheck
- Registry > Invoke-RegistryAlwaysInstallElevatedCheck
- Network > Invoke-TcpEndpointCheck
- Network > Invoke-UdpEndpointCheck
- Misc > Invoke-WindowsUpdateCheck
- Misc > Invoke-SystemInformationCheck
- Misc > Invoke-LocalAdminGroupCheck
- Misc > Invoke-MachineRoleCheck
- Misc > Invoke-SystemStartupHistoryCheck
- Misc > Invoke-SystemStartupCheck
- Misc > Invoke-SystemDriveCheck
