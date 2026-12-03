// language: C++17, file: driver.h, target: Windows 10/11 kernel, WDK 11, MSVC
#pragma once
#include <ntddk.h>
#include <wdm.h>

#define DEVICE_NAME     L"\\Device\\HWIDSpoofer"
#define SYMLINK_NAME    L"\\DosDevices\\HWIDSpoofer"
#define DEVICE_TAG      'diWH'

// IOCTL codes
#define IOCTL_SPOOF_DISK    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_SPOOF_SMBIOS  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_SPOOF_MAC     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_RESTORE_ALL   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_GET_STATUS    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x804, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define SERIAL_MAX_LEN  64
#define MAC_LEN         6

#pragma pack(push, 1)
typedef struct _SPOOF_CONFIG {
    WCHAR diskSerial[SERIAL_MAX_LEN];
    WCHAR smbiosSerial[SERIAL_MAX_LEN];
    WCHAR smbiosUUID[64];
    UCHAR macAddress[MAC_LEN];
    BOOLEAN spoofDisk;
    BOOLEAN spoofSmbios;
    BOOLEAN spoofMac;
} SPOOF_CONFIG, *PSPOOF_CONFIG;

typedef struct _SPOOF_STATUS {
    BOOLEAN diskSpoofed;
    BOOLEAN smbiosSpoofed;
    BOOLEAN macSpoofed;
    WCHAR currentDiskSerial[SERIAL_MAX_LEN];
    WCHAR currentSmbiosSerial[SERIAL_MAX_LEN];
    UCHAR currentMac[MAC_LEN];
} SPOOF_STATUS, *PSPOOF_STATUS;
#pragma pack(pop)

DRIVER_INITIALIZE DriverEntry;
DRIVER_UNLOAD     DriverUnload;

_Dispatch_type_(IRP_MJ_CREATE)
_Dispatch_type_(IRP_MJ_CLOSE)
DRIVER_DISPATCH DispatchCreateClose;

_Dispatch_type_(IRP_MJ_DEVICE_CONTROL)
DRIVER_DISPATCH DispatchControl;

extern SPOOF_CONFIG g_SpoofConfig;
