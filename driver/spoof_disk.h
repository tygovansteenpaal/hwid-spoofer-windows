// language: C++17, file: spoof_disk.h, target: Windows kernel, WDK 11
#pragma once
#include <ntddk.h>
#include <wdm.h>
#include <ntddstor.h>

NTSTATUS InitDiskSpoof(VOID);
VOID     CleanupDiskSpoof(VOID);
NTSTATUS AttachToStorageDevices(VOID);

// IRP completion routine that patches storage descriptor serial
IO_COMPLETION_ROUTINE StorageQueryCompletion;

NTSTATUS NTAPI StorageQueryCompletion(
    _In_ PDEVICE_OBJECT DeviceObject,
    _In_ PIRP Irp,
    _In_opt_ PVOID Context
);

typedef struct _DISK_FILTER_EXTENSION {
    PDEVICE_OBJECT LowerDevice;
    PDEVICE_OBJECT SelfDevice;
    BOOLEAN        Active;
} DISK_FILTER_EXTENSION, *PDISK_FILTER_EXTENSION;

DRIVER_DISPATCH DiskFilterDeviceControl;
DRIVER_DISPATCH DiskFilterPassthrough;
DRIVER_ADD_DEVICE DiskFilterAddDevice;
