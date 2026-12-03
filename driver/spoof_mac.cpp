// language: C++17, file: spoof_mac.cpp, target: Windows 10/11 kernel, WDK 11
// Spoofs NIC MAC addresses via registry (NetworkAddress value under NIC class key)

#include "spoof_mac.h"
#include "driver.h"
#include <ntstrsafe.h>

static ADAPTER_INFO g_Adapters[MAX_ADAPTERS] = { 0 };
static ULONG        g_AdapterCount           = 0;

VOID GenerateRandomMac(_Out_ PUCHAR Mac)
{
    LARGE_INTEGER ts;
    KeQuerySystemTimePrecise(&ts);
    ULONG64 r = (ULONG64)ts.QuadPart ^ 0xDEADBEEFCAFEBABEULL;
    for (INT i = 0; i < 6; i++) {
        r = r * 6364136223846793005ULL + 1442695040888963407ULL;
        Mac[i] = (UCHAR)(r >> 56);
    }
    MAC_SET_LOCALLY_ADMINISTERED(Mac);
}

static NTSTATUS WriteNetworkAddress(
    _In_ PCWSTR SubKeyName,
    _In_ PUCHAR Mac)
{
    // Build full key path
    WCHAR fullPath[512];
    ULONG pathLen = (ULONG)(wcslen(NIC_CLASS_KEY) + 1 + wcslen(SubKeyName) + 1);
    if (pathLen * sizeof(WCHAR) > sizeof(fullPath)) return STATUS_BUFFER_OVERFLOW;

    RtlStringCbCopyW(fullPath, sizeof(fullPath), NIC_CLASS_KEY);
    RtlStringCbCatW(fullPath, sizeof(fullPath), L"\\");
    RtlStringCbCatW(fullPath, sizeof(fullPath), SubKeyName);

    UNICODE_STRING keyPath;
    RtlInitUnicodeString(&keyPath, fullPath);

    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &keyPath, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    HANDLE hKey = NULL;
    NTSTATUS status = ZwOpenKey(&hKey, KEY_SET_VALUE, &oa);
    if (!NT_SUCCESS(status)) return status;

    // Format MAC as 12 hex chars, no separators
    WCHAR macStr[13] = { 0 };
    for (INT i = 0; i < 6; i++) {
        WCHAR hi = (Mac[i] >> 4) < 10 ? L'0' + (Mac[i] >> 4) : L'A' + (Mac[i] >> 4) - 10;
        WCHAR lo = (Mac[i] & 0xF) < 10 ? L'0' + (Mac[i] & 0xF) : L'A' + (Mac[i] & 0xF) - 10;
        macStr[i * 2]     = hi;
        macStr[i * 2 + 1] = lo;
    }
    macStr[12] = L'\0';

    UNICODE_STRING valueName;
    RtlInitUnicodeString(&valueName, L"NetworkAddress");

    status = ZwSetValueKey(hKey, &valueName, 0, REG_SZ,
                           macStr, (ULONG)(wcslen(macStr) + 1) * sizeof(WCHAR));
    ZwClose(hKey);
    return status;
}

static NTSTATUS DeleteNetworkAddress(_In_ PCWSTR SubKeyName)
{
    WCHAR fullPath[512];
    RtlStringCbCopyW(fullPath, sizeof(fullPath), NIC_CLASS_KEY);
    RtlStringCbCatW(fullPath, sizeof(fullPath), L"\\");
    RtlStringCbCatW(fullPath, sizeof(fullPath), SubKeyName);

    UNICODE_STRING keyPath;
    RtlInitUnicodeString(&keyPath, fullPath);

    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &keyPath, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    HANDLE hKey = NULL;
    NTSTATUS status = ZwOpenKey(&hKey, KEY_SET_VALUE, &oa);
    if (!NT_SUCCESS(status)) return status;

    UNICODE_STRING valueName;
    RtlInitUnicodeString(&valueName, L"NetworkAddress");
    ZwDeleteValueKey(hKey, &valueName);
    ZwClose(hKey);
    return STATUS_SUCCESS;
}

NTSTATUS EnumerateNicAdapters(
    _Out_ PADAPTER_INFO Adapters,
    _Out_ PULONG        Count)
{
    *Count = 0;
    UNICODE_STRING keyPath;
    RtlInitUnicodeString(&keyPath, NIC_CLASS_KEY);

    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &keyPath, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    HANDLE hKey = NULL;
    NTSTATUS status = ZwOpenKey(&hKey, KEY_ENUMERATE_SUB_KEYS, &oa);
    if (!NT_SUCCESS(status)) return status;

    ULONG idx = 0;
    UCHAR infoBuf[512];

    while (*Count < MAX_ADAPTERS)
    {
        ULONG resultLen = 0;
        status = ZwEnumerateKey(hKey, idx++,
            KeyBasicInformation,
            infoBuf, sizeof(infoBuf), &resultLen);

        if (status == STATUS_NO_MORE_ENTRIES) { status = STATUS_SUCCESS; break; }
        if (!NT_SUCCESS(status)) break;

        PKEY_BASIC_INFORMATION ki = (PKEY_BASIC_INFORMATION)infoBuf;
        // Skip "Properties" subkey
        if (ki->NameLength >= 10 &&
            RtlCompareMemory(ki->Name, L"Properties", 10) == 10) continue;

        // Store 4-digit subkey name ("0000".."0031")
        ULONG copyChars = min(ki->NameLength / sizeof(WCHAR), (ULONG)7);
        RtlCopyMemory(Adapters[*Count].SubKeyName, ki->Name, copyChars * sizeof(WCHAR));
        Adapters[*Count].SubKeyName[copyChars] = L'\0';
        (*Count)++;
    }

    ZwClose(hKey);
    return status;
}

NTSTATUS SpoofAllMacAddresses(_In_ PUCHAR NewMac)
{
    g_AdapterCount = 0;
    NTSTATUS status = EnumerateNicAdapters(g_Adapters, &g_AdapterCount);
    if (!NT_SUCCESS(status)) return status;

    for (ULONG i = 0; i < g_AdapterCount; i++)
    {
        UCHAR mac[6];
        if (NewMac) {
            RtlCopyMemory(mac, NewMac, 6);
        } else {
            GenerateRandomMac(mac);
            // Vary last 2 bytes per adapter
            mac[4] ^= (UCHAR)i;
            mac[5] ^= (UCHAR)(i * 0x37);
            MAC_SET_LOCALLY_ADMINISTERED(mac);
        }
        RtlCopyMemory(g_Adapters[i].SpoofedMAC, mac, 6);
        g_Adapters[i].Spoofed = TRUE;

        WriteNetworkAddress(g_Adapters[i].SubKeyName, mac);
        DbgPrint("[HWIDSpoofer] adapter %ws MAC spoofed: %02X:%02X:%02X:%02X:%02X:%02X\n",
            g_Adapters[i].SubKeyName,
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    }

    DbgPrint("[HWIDSpoofer] %lu adapters spoofed. Disable/re-enable NICs to apply.\n", g_AdapterCount);
    return STATUS_SUCCESS;
}

NTSTATUS RestoreAllMacAddresses(VOID)
{
    for (ULONG i = 0; i < g_AdapterCount; i++) {
        if (g_Adapters[i].Spoofed) {
            DeleteNetworkAddress(g_Adapters[i].SubKeyName);
            g_Adapters[i].Spoofed = FALSE;
        }
    }
    return STATUS_SUCCESS;
}
