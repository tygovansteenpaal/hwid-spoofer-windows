# HWID Spoofer — Windows

Kernel-mode hardware identifier spoofer for Windows 10/11. Patches disk serials, SMBIOS data, and NIC MAC addresses from ring-0 without leaving usermode artifacts.

## Features

| Component | Method | Notes |
|---|---|---|
| Disk serial | IRP completion hook on `IOCTL_STORAGE_QUERY_PROPERTY` | Patches `STORAGE_DEVICE_DESCRIPTOR` in-flight |
| SMBIOS UUID + serial | Registry patch on `mssmbios\Data\SMBiosData` | Type1 + Type2; reboot to apply |
| NIC MAC addresses | Registry `NetworkAddress` per adapter | All adapters; disable/re-enable to apply |
| Volume serial | `NtSetVolumeInformationFile` | Usermode, instant |

## Requirements

- Windows 10 1903+ / Windows 11
- Visual Studio 2022 + WDK 11 (10.0.26100.0+)
- Administrator + test signing mode, OR a signed driver cert
- To enable test signing: `bcdedit /set testsigning on` then reboot

## Build

```bat
build.bat
```

The kernel driver requires a WDK driver project. The usermode CLI compiles with MSVC directly.

## Load driver

```bat
sc create HWIDSpoofer binPath= "C:\path\HWIDSpoofer.sys" type= kernel start= demand
sc start HWIDSpoofer
```

## Usage

```
hwid-spoofer-cli.exe --all                     # random values for everything
hwid-spoofer-cli.exe --disk S3R14LX4B          # specific disk serial
hwid-spoofer-cli.exe --smbios --mac            # smbios + all NICs
hwid-spoofer-cli.exe --mac 02:4A:3B:7C:8D:9E  # specific MAC
hwid-spoofer-cli.exe --restore                 # undo everything
hwid-spoofer-cli.exe --status                  # current state
```

## Architecture

```
usermode CLI
     |
     | DeviceIoControl
     v
\Device\HWIDSpoofer  (kernel driver)
     |
     |-- disk spoof:   filter driver attached to disk device stack
     |                 intercepts IRP_MJ_DEVICE_CONTROL completions
     |                 patches STORAGE_DEVICE_DESCRIPTOR.SerialNumberOffset
     |
     |-- SMBIOS spoof: ZwOpenKey/ZwSetValueKey on mssmbios\Data
     |                 patches Type1 UUID (bytes 8-23) + serial strings
     |                 patches Type2 baseboard serial
     |
     '-- MAC spoof:    ZwSetValueKey NetworkAddress in NIC class key
                       per-adapter, random or caller-supplied
```

## Applying MAC changes

After running `--mac`, disable and re-enable each NIC:
```bat
netsh interface set interface "Ethernet" disable
netsh interface set interface "Ethernet" enable
```
Or via Device Manager.

## Notes on SMBIOS

The registry patch survives reboots (mssmbios reads at boot). To revert: run `--restore` before rebooting, or restore `SMBiosData` from your backup.
