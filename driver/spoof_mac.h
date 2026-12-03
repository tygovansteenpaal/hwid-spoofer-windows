// language: C++17, file: spoof_mac.h, target: Windows kernel, WDK 11
#pragma once
#include <ntddk.h>
#include <wdm.h>

#define NIC_CLASS_KEY \
    L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\Class\\{4D36E972-E325-11CE-BFC1-08002BE10318}"

#define MAX_ADAPTERS 32

typedef struct _ADAPTER_INFO {
    WCHAR SubKeyName[8];           // e.g. "0000", "0001"
    WCHAR DriverDesc[256];
    UCHAR OriginalMAC[6];
    UCHAR SpoofedMAC[6];
    BOOLEAN Spoofed;
} ADAPTER_INFO, *PADAPTER_INFO;

NTSTATUS SpoofAllMacAddresses(_In_ PUCHAR NewMac);
NTSTATUS RestoreAllMacAddresses(VOID);
NTSTATUS EnumerateNicAdapters(
    _Out_ PADAPTER_INFO Adapters,
    _Out_ PULONG        Count
);
VOID GenerateRandomMac(_Out_ PUCHAR Mac);

// Locally administered, unicast MAC: set bit1 of byte0, clear bit0
#define MAC_SET_LOCALLY_ADMINISTERED(mac) \
    do { (mac)[0] |= 0x02; (mac)[0] &= ~0x01; } while(0)
