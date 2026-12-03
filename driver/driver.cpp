// language: C++17, file: driver.cpp, target: Windows 10/11 kernel, WDK 11, MSVC
// Kernel-mode HWID spoofer driver — disk serial, SMBIOS, MAC address

#include "driver.h"
#include "spoof_disk.h"
#include "spoof_smbios.h"
#include "spoof_mac.h"

SPOOF_CONFIG g_SpoofConfig = { 0 };

static PDEVICE_OBJECT g_DeviceObject = NULL;

DRIVER_UNLOAD DriverUnload;
VOID DriverUnload(_In_ PDRIVER_OBJECT DriverObject)
{
    UNICODE_STRING symLink;
    RtlInitUnicodeString(&symLink, SYMLINK_NAME);
    IoDeleteSymbolicLink(&symLink);

    CleanupDiskSpoof();

    if (g_DeviceObject)
        IoDeleteDevice(g_DeviceObject);

    UNREFERENCED_PARAMETER(DriverObject);
}

NTSTATUS DispatchCreateClose(
    _In_ PDEVICE_OBJECT DeviceObject,
    _In_ PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

NTSTATUS DispatchControl(
    _In_ PDEVICE_OBJECT DeviceObject,
    _In_ PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);

    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    ULONG code    = stack->Parameters.DeviceIoControl.IoControlCode;
    ULONG inLen   = stack->Parameters.DeviceIoControl.InputBufferLength;
    ULONG outLen  = stack->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID buf     = Irp->AssociatedIrp.SystemBuffer;

    NTSTATUS status = STATUS_SUCCESS;
    ULONG_PTR info  = 0;

    switch (code)
    {
    case IOCTL_SPOOF_DISK:
    {
        if (inLen < sizeof(SPOOF_CONFIG)) { status = STATUS_BUFFER_TOO_SMALL; break; }
        PSPOOF_CONFIG cfg = (PSPOOF_CONFIG)buf;
        RtlCopyMemory(g_SpoofConfig.diskSerial, cfg->diskSerial,
                      sizeof(g_SpoofConfig.diskSerial));
        g_SpoofConfig.spoofDisk = TRUE;
        status = InitDiskSpoof();
        break;
    }
    case IOCTL_SPOOF_SMBIOS:
    {
        if (inLen < sizeof(SPOOF_CONFIG)) { status = STATUS_BUFFER_TOO_SMALL; break; }
        PSPOOF_CONFIG cfg = (PSPOOF_CONFIG)buf;
        status = SpoofSmbiosData(cfg->smbiosSerial, cfg->smbiosUUID);
        if (NT_SUCCESS(status)) g_SpoofConfig.spoofSmbios = TRUE;
        break;
    }
    case IOCTL_SPOOF_MAC:
    {
        if (inLen < sizeof(SPOOF_CONFIG)) { status = STATUS_BUFFER_TOO_SMALL; break; }
        PSPOOF_CONFIG cfg = (PSPOOF_CONFIG)buf;
        status = SpoofAllMacAddresses(cfg->macAddress);
        if (NT_SUCCESS(status)) g_SpoofConfig.spoofMac = TRUE;
        break;
    }
    case IOCTL_RESTORE_ALL:
    {
        CleanupDiskSpoof();
        RestoreAllMacAddresses();
        RtlZeroMemory(&g_SpoofConfig, sizeof(g_SpoofConfig));
        break;
    }
    case IOCTL_GET_STATUS:
    {
        if (outLen < sizeof(SPOOF_STATUS)) { status = STATUS_BUFFER_TOO_SMALL; break; }
        PSPOOF_STATUS st = (PSPOOF_STATUS)buf;
        RtlZeroMemory(st, sizeof(*st));
        st->diskSpoofed   = g_SpoofConfig.spoofDisk;
        st->smbiosSpoofed = g_SpoofConfig.spoofSmbios;
        st->macSpoofed    = g_SpoofConfig.spoofMac;
        RtlCopyMemory(st->currentDiskSerial, g_SpoofConfig.diskSerial,
                      sizeof(st->currentDiskSerial));
        info = sizeof(SPOOF_STATUS);
        break;
    }
    default:
        status = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }

    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = info;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

NTSTATUS DriverEntry(
    _In_ PDRIVER_OBJECT  DriverObject,
    _In_ PUNICODE_STRING RegistryPath)
{
    UNREFERENCED_PARAMETER(RegistryPath);

    UNICODE_STRING devName, symLink;
    RtlInitUnicodeString(&devName,  DEVICE_NAME);
    RtlInitUnicodeString(&symLink,  SYMLINK_NAME);

    NTSTATUS status = IoCreateDevice(
        DriverObject,
        0,
        &devName,
        FILE_DEVICE_UNKNOWN,
        FILE_DEVICE_SECURE_OPEN,
        FALSE,
        &g_DeviceObject);

    if (!NT_SUCCESS(status)) return status;

    status = IoCreateSymbolicLink(&symLink, &devName);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(g_DeviceObject);
        return status;
    }

    DriverObject->DriverUnload                         = DriverUnload;
    DriverObject->MajorFunction[IRP_MJ_CREATE]        = DispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE]         = DispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = DispatchControl;

    g_DeviceObject->Flags &= ~DO_DEVICE_INITIALIZING;

    DbgPrint("[HWIDSpoofer] driver loaded\n");
    return STATUS_SUCCESS;
}
