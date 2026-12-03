// language: C++17, file: spoof_smbios.cpp, target: Windows 10/11 kernel, WDK 11
// Patches SMBIOS data in registry — Type1 UUID, System/Baseboard serials

#include "spoof_smbios.h"
#include "driver.h"

#define SMBIOS_REG_KEY \
    L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services\\mssmbios\\Data"
#define SMBIOS_VALUE_NAME  L"SMBiosData"

PSMBIOS_HEADER FindSmbiosStructure(
    _In_ PUCHAR TableBase,
    _In_ ULONG  TableSize,
    _In_ UCHAR  Type)
{
    PUCHAR p = TableBase;
    PUCHAR end = TableBase + TableSize;

    while (p + sizeof(SMBIOS_HEADER) < end)
    {
        PSMBIOS_HEADER hdr = (PSMBIOS_HEADER)p;
        if (hdr->Type == 127) break; // end-of-table
        if (hdr->Type == Type) return hdr;

        // Skip formatted section
        p += hdr->Length;
        // Skip string section (double-null terminated)
        while (p + 1 < end) {
            if (p[0] == 0 && p[1] == 0) { p += 2; break; }
            p++;
        }
    }
    return NULL;
}

// Replace a string at index stringIdx in the structure's string section
static NTSTATUS ReplaceString(
    _In_    PUCHAR   TableBase,
    _In_    ULONG    TableSize,
    _In_    PSMBIOS_HEADER Hdr,
    _In_    UCHAR    StringIdx,
    _In_    PCSTR    NewStr,
    _Out_   PVOID*   OutTable,
    _Out_   PULONG   OutSize)
{
    if (StringIdx == 0) return STATUS_INVALID_PARAMETER;

    // Find start of string section
    PUCHAR strStart = (PUCHAR)Hdr + Hdr->Length;
    PUCHAR strEnd   = strStart;
    // Walk to double-null
    while ((ULONG)(strEnd - TableBase) + 1 < TableSize) {
        if (strEnd[0] == 0 && strEnd[1] == 0) { strEnd += 2; break; }
        strEnd++;
    }

    // Find the target string (1-indexed)
    PUCHAR target = strStart;
    for (UCHAR i = 1; i < StringIdx && target < strEnd; i++) {
        target += strlen((PCHAR)target) + 1;
    }
    if (target >= strEnd) return STATUS_NOT_FOUND;

    SIZE_T oldLen = strlen((PCHAR)target);
    SIZE_T newLen = strlen(NewStr);
    LONG   delta  = (LONG)newLen - (LONG)oldLen;

    ULONG newTableSize = TableSize + (ULONG)delta;
    PUCHAR newTable = (PUCHAR)ExAllocatePoolWithTag(NonPagedPool, newTableSize, DEVICE_TAG);
    if (!newTable) return STATUS_INSUFFICIENT_RESOURCES;

    // Copy everything before target string
    SIZE_T prefix = (SIZE_T)(target - TableBase);
    RtlCopyMemory(newTable, TableBase, prefix);
    // Write new string
    RtlCopyMemory(newTable + prefix, NewStr, newLen + 1);
    // Copy rest
    SIZE_T suffix = TableSize - prefix - oldLen - 1;
    RtlCopyMemory(newTable + prefix + newLen + 1, target + oldLen + 1, suffix);

    *OutTable = newTable;
    *OutSize  = newTableSize;
    return STATUS_SUCCESS;
}

NTSTATUS ReadSmbiosFromRegistry(
    _Out_ PVOID*  DataBuffer,
    _Out_ PULONG  DataSize)
{
    UNICODE_STRING keyPath, valueName;
    RtlInitUnicodeString(&keyPath,    SMBIOS_REG_KEY);
    RtlInitUnicodeString(&valueName,  SMBIOS_VALUE_NAME);

    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &keyPath, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    HANDLE hKey = NULL;
    NTSTATUS status = ZwOpenKey(&hKey, KEY_READ, &oa);
    if (!NT_SUCCESS(status)) return status;

    // Query size first
    ULONG resultLen = 0;
    status = ZwQueryValueKey(hKey, &valueName, KeyValuePartialInformation, NULL, 0, &resultLen);
    if (status != STATUS_BUFFER_TOO_SMALL && status != STATUS_BUFFER_OVERFLOW) {
        ZwClose(hKey);
        return status;
    }

    PKEY_VALUE_PARTIAL_INFORMATION info =
        (PKEY_VALUE_PARTIAL_INFORMATION)ExAllocatePoolWithTag(NonPagedPool, resultLen, DEVICE_TAG);
    if (!info) { ZwClose(hKey); return STATUS_INSUFFICIENT_RESOURCES; }

    status = ZwQueryValueKey(hKey, &valueName, KeyValuePartialInformation, info, resultLen, &resultLen);
    ZwClose(hKey);

    if (!NT_SUCCESS(status)) { ExFreePoolWithTag(info, DEVICE_TAG); return status; }

    *DataSize   = info->DataLength;
    *DataBuffer = ExAllocatePoolWithTag(NonPagedPool, info->DataLength, DEVICE_TAG);
    if (!*DataBuffer) { ExFreePoolWithTag(info, DEVICE_TAG); return STATUS_INSUFFICIENT_RESOURCES; }

    RtlCopyMemory(*DataBuffer, info->Data, info->DataLength);
    ExFreePoolWithTag(info, DEVICE_TAG);
    return STATUS_SUCCESS;
}

NTSTATUS WriteSmbiosToRegistry(
    _In_ PVOID  DataBuffer,
    _In_ ULONG  DataSize)
{
    UNICODE_STRING keyPath, valueName;
    RtlInitUnicodeString(&keyPath,   SMBIOS_REG_KEY);
    RtlInitUnicodeString(&valueName, SMBIOS_VALUE_NAME);

    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &keyPath, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    HANDLE hKey = NULL;
    NTSTATUS status = ZwOpenKey(&hKey, KEY_SET_VALUE, &oa);
    if (!NT_SUCCESS(status)) return status;

    status = ZwSetValueKey(hKey, &valueName, 0, REG_BINARY, DataBuffer, DataSize);
    ZwClose(hKey);
    return status;
}

NTSTATUS SpoofSmbiosData(
    _In_ PCWSTR NewSerialW,
    _In_ PCWSTR NewUUIDW)
{
    PVOID rawTable = NULL;
    ULONG rawSize  = 0;
    NTSTATUS status = ReadSmbiosFromRegistry(&rawTable, &rawSize);
    if (!NT_SUCCESS(status)) return status;

    // Convert WCHAR serial to narrow
    CHAR  newSerial[SERIAL_MAX_LEN] = { 0 };
    for (SIZE_T i = 0; i < SERIAL_MAX_LEN - 1 && NewSerialW[i]; i++)
        newSerial[i] = (CHAR)NewSerialW[i];

    // Find Type 1 structure
    PSMBIOS_HEADER hdr1 = FindSmbiosStructure((PUCHAR)rawTable, rawSize, 1);
    if (hdr1 && hdr1->Length >= sizeof(SMBIOS_TYPE1))
    {
        PSMBIOS_TYPE1 t1 = (PSMBIOS_TYPE1)hdr1;

        // Patch UUID bytes in-place (16 bytes at offset 8 in Type1)
        // Generate random UUID if none supplied
        if (NewUUIDW && NewUUIDW[0] == L'\0') {
            LARGE_INTEGER ts;
            KeQuerySystemTimePrecise(&ts);
            ULONG64 r = (ULONG64)ts.QuadPart;
            for (INT i = 0; i < 16; i++) {
                r = r * 6364136223846793005ULL + 1442695040888963407ULL;
                t1->UUID[i] = (UCHAR)(r >> 56);
            }
            // Set version 4, variant 1
            t1->UUID[6] = (t1->UUID[6] & 0x0F) | 0x40;
            t1->UUID[8] = (t1->UUID[8] & 0x3F) | 0x80;
        }

        // Replace serial string
        if (newSerial[0] != '\0' && t1->SerialNumber > 0)
        {
            PVOID newTable = NULL;
            ULONG newSize  = 0;
            status = ReplaceString(
                (PUCHAR)rawTable, rawSize, hdr1,
                t1->SerialNumber, newSerial,
                &newTable, &newSize);

            if (NT_SUCCESS(status)) {
                ExFreePoolWithTag(rawTable, DEVICE_TAG);
                rawTable = newTable;
                rawSize  = newSize;
            }
        }
    }

    // Also patch Type 2 (baseboard) serial
    PSMBIOS_HEADER hdr2 = FindSmbiosStructure((PUCHAR)rawTable, rawSize, 2);
    if (hdr2 && hdr2->Length >= sizeof(SMBIOS_TYPE2))
    {
        PSMBIOS_TYPE2 t2 = (PSMBIOS_TYPE2)hdr2;
        if (newSerial[0] != '\0' && t2->SerialNumber > 0)
        {
            PVOID newTable = NULL;
            ULONG newSize  = 0;
            NTSTATUS s2 = ReplaceString(
                (PUCHAR)rawTable, rawSize, hdr2,
                t2->SerialNumber, newSerial,
                &newTable, &newSize);
            if (NT_SUCCESS(s2)) {
                ExFreePoolWithTag(rawTable, DEVICE_TAG);
                rawTable = newTable;
                rawSize  = newSize;
            }
        }
    }

    status = WriteSmbiosToRegistry(rawTable, rawSize);
    ExFreePoolWithTag(rawTable, DEVICE_TAG);

    if (NT_SUCCESS(status))
        DbgPrint("[HWIDSpoofer] SMBIOS patched, reboot to apply\n");

    return status;
}
