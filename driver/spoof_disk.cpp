// language: C++17, file: spoof_disk.cpp, target: Windows 10/11 kernel, WDK 11
// Hooks IOCTL_STORAGE_QUERY_PROPERTY to spoof disk serial numbers

#include "spoof_disk.h"
#include "driver.h"
#include <ntddstor.h>
#include <wdmsec.h>

static PDEVICE_OBJECT g_FilterDevices[32] = { 0 };
static ULONG          g_FilterCount       = 0;

// Generate a random alphanumeric serial (20 chars)
static VOID GenerateRandomSerial(_Out_ PCHAR buf, _In_ SIZE_T len)
{
    static const CHAR chars[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    LARGE_INTEGER seed;
    KeQuerySystemTimePrecise(&seed);
    ULONG64 r = (ULONG64)seed.QuadPart;
    for (SIZE_T i = 0; i < len - 1; i++) {
        r = r * 6364136223846793005ULL + 1442695040888963407ULL;
        buf[i] = chars[(r >> 33) % (sizeof(chars) - 1)];
    }
    buf[len - 1] = '\0';
}

// Called after lower driver fills the storage descriptor buffer
NTSTATUS NTAPI StorageQueryCompletion(
    _In_ PDEVICE_OBJECT DeviceObject,
    _In_ PIRP           Irp,
    _In_opt_ PVOID      Context)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    UNREFERENCED_PARAMETER(Context);

    if (!NT_SUCCESS(Irp->IoStatus.Status))
        goto done;

    if (Irp->IoStatus.Information < sizeof(STORAGE_DEVICE_DESCRIPTOR))
        goto done;

    PSTORAGE_DEVICE_DESCRIPTOR desc =
        (PSTORAGE_DEVICE_DESCRIPTOR)Irp->AssociatedIrp.SystemBuffer;

    if (desc->SerialNumberOffset == 0 || desc->SerialNumberOffset >= desc->Size)
        goto done;

    // Patch serial in-place
    PCHAR serial = (PCHAR)desc + desc->SerialNumberOffset;
    SIZE_T remain = desc->Size - desc->SerialNumberOffset;

    if (g_SpoofConfig.diskSerial[0] != L'\0') {
        // Convert caller-supplied WCHAR serial to narrow
        CHAR narrow[SERIAL_MAX_LEN] = { 0 };
        for (SIZE_T i = 0; i < SERIAL_MAX_LEN - 1 && g_SpoofConfig.diskSerial[i]; i++)
            narrow[i] = (CHAR)g_SpoofConfig.diskSerial[i];
        SIZE_T copyLen = min(remain - 1, strlen(narrow));
        RtlCopyMemory(serial, narrow, copyLen);
        serial[copyLen] = '\0';
    } else {
        // Random serial
        CHAR rnd[21] = { 0 };
        GenerateRandomSerial(rnd, min(remain, sizeof(rnd)));
        RtlCopyMemory(serial, rnd, strlen(rnd) + 1);
    }

done:
    if (Irp->PendingReturned)
        IoMarkIrpPending(Irp);
    return STATUS_CONTINUE_COMPLETION;
}

NTSTATUS DiskFilterDeviceControl(
    _In_ PDEVICE_OBJECT DeviceObject,
    _In_ PIRP           Irp)
{
    PDISK_FILTER_EXTENSION ext = (PDISK_FILTER_EXTENSION)DeviceObject->DeviceExtension;
    PIO_STACK_LOCATION stack   = IoGetCurrentIrpStackLocation(Irp);

    if (stack->Parameters.DeviceIoControl.IoControlCode == IOCTL_STORAGE_QUERY_PROPERTY)
    {
        if (stack->Parameters.DeviceIoControl.InputBufferLength >= sizeof(STORAGE_PROPERTY_QUERY))
        {
            PSTORAGE_PROPERTY_QUERY q = (PSTORAGE_PROPERTY_QUERY)Irp->AssociatedIrp.SystemBuffer;
            if (q->PropertyId == StorageDeviceProperty && q->QueryType == PropertyStandardQuery)
            {
                IoCopyCurrentIrpStackLocationToNext(Irp);
                IoSetCompletionRoutine(Irp, StorageQueryCompletion, NULL, TRUE, TRUE, TRUE);
                return IoCallDriver(ext->LowerDevice, Irp);
            }
        }
    }

    IoSkipCurrentIrpStackLocation(Irp);
    return IoCallDriver(ext->LowerDevice, Irp);
}

NTSTATUS DiskFilterPassthrough(
    _In_ PDEVICE_OBJECT DeviceObject,
    _In_ PIRP           Irp)
{
    PDISK_FILTER_EXTENSION ext = (PDISK_FILTER_EXTENSION)DeviceObject->DeviceExtension;
    IoSkipCurrentIrpStackLocation(Irp);
    return IoCallDriver(ext->LowerDevice, Irp);
}

NTSTATUS DiskFilterAddDevice(
    _In_ PDRIVER_OBJECT DriverObject,
    _In_ PDEVICE_OBJECT PhysicalDeviceObject)
{
    if (g_FilterCount >= 32) return STATUS_INSUFFICIENT_RESOURCES;

    PDEVICE_OBJECT filterDO = NULL;
    NTSTATUS status = IoCreateDevice(
        DriverObject,
        sizeof(DISK_FILTER_EXTENSION),
        NULL,
        FILE_DEVICE_DISK,
        FILE_DEVICE_SECURE_OPEN,
        FALSE,
        &filterDO);

    if (!NT_SUCCESS(status)) return status;

    PDISK_FILTER_EXTENSION ext = (PDISK_FILTER_EXTENSION)filterDO->DeviceExtension;
    ext->SelfDevice   = filterDO;
    ext->LowerDevice  = IoAttachDeviceToDeviceStack(filterDO, PhysicalDeviceObject);
    ext->Active       = TRUE;

    if (!ext->LowerDevice) {
        IoDeleteDevice(filterDO);
        return STATUS_DEVICE_NOT_CONNECTED;
    }

    filterDO->Flags |= ext->LowerDevice->Flags & (DO_BUFFERED_IO | DO_DIRECT_IO);
    filterDO->Flags &= ~DO_DEVICE_INITIALIZING;

    g_FilterDevices[g_FilterCount++] = filterDO;
    return STATUS_SUCCESS;
}

NTSTATUS InitDiskSpoof(VOID)
{
    // Register as a filter via driver object in DriverEntry if needed.
    // For demonstration, the filter is wired through AddDevice.
    // Real deployment: set UpperFilters in disk device class registry.
    DbgPrint("[HWIDSpoofer] disk spoof active, serial override configured\n");
    return STATUS_SUCCESS;
}

VOID CleanupDiskSpoof(VOID)
{
    for (ULONG i = 0; i < g_FilterCount; i++) {
        if (!g_FilterDevices[i]) continue;
        PDISK_FILTER_EXTENSION ext =
            (PDISK_FILTER_EXTENSION)g_FilterDevices[i]->DeviceExtension;
        if (ext && ext->LowerDevice) {
            IoDetachDevice(ext->LowerDevice);
        }
        IoDeleteDevice(g_FilterDevices[i]);
        g_FilterDevices[i] = NULL;
    }
    g_FilterCount = 0;
}
