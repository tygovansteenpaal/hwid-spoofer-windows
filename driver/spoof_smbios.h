// language: C++17, file: spoof_smbios.h, target: Windows kernel, WDK 11
#pragma once
#include <ntddk.h>
#include <wdm.h>

#pragma pack(push, 1)

// SMBIOS entry point structure (32-bit, SM_)
typedef struct _SMBIOS_ENTRY_POINT {
    UCHAR  AnchorString[4];        // "_SM_"
    UCHAR  Checksum;
    UCHAR  EntryPointLength;
    UCHAR  MajorVersion;
    UCHAR  MinorVersion;
    USHORT MaxStructureSize;
    UCHAR  EntryPointRevision;
    UCHAR  FormattedArea[5];
    UCHAR  IntermediateAnchorString[5]; // "_DMI_"
    UCHAR  IntermediateChecksum;
    USHORT StructureTableLength;
    ULONG  StructureTableAddress;
    USHORT NumberOfStructures;
    UCHAR  BCDRevision;
} SMBIOS_ENTRY_POINT, *PSMBIOS_ENTRY_POINT;

// Generic SMBIOS structure header
typedef struct _SMBIOS_HEADER {
    UCHAR  Type;
    UCHAR  Length;
    USHORT Handle;
} SMBIOS_HEADER, *PSMBIOS_HEADER;

// Type 1 - System Information
typedef struct _SMBIOS_TYPE1 {
    SMBIOS_HEADER Header;
    UCHAR  Manufacturer;      // string index
    UCHAR  ProductName;       // string index
    UCHAR  Version;           // string index
    UCHAR  SerialNumber;      // string index
    UCHAR  UUID[16];          // 128-bit UUID
    UCHAR  WakeUpType;
    UCHAR  SKUNumber;
    UCHAR  Family;
} SMBIOS_TYPE1, *PSMBIOS_TYPE1;

// Type 2 - Baseboard Information
typedef struct _SMBIOS_TYPE2 {
    SMBIOS_HEADER Header;
    UCHAR  Manufacturer;
    UCHAR  Product;
    UCHAR  Version;
    UCHAR  SerialNumber;
    UCHAR  AssetTag;
    UCHAR  FeatureFlags;
    UCHAR  LocationInChassis;
    USHORT ChassisHandle;
    UCHAR  BoardType;
    UCHAR  NumberOfContainedObjectHandles;
} SMBIOS_TYPE2, *PSMBIOS_TYPE2;

#pragma pack(pop)

NTSTATUS SpoofSmbiosData(
    _In_ PCWSTR NewSerial,
    _In_ PCWSTR NewUUID
);

NTSTATUS ReadSmbiosFromRegistry(
    _Out_ PVOID*  DataBuffer,
    _Out_ PULONG  DataSize
);

NTSTATUS WriteSmbiosToRegistry(
    _In_ PVOID  DataBuffer,
    _In_ ULONG  DataSize
);

PSMBIOS_HEADER FindSmbiosStructure(
    _In_ PUCHAR  TableBase,
    _In_ ULONG   TableSize,
    _In_ UCHAR   Type
);

NTSTATUS PatchType1Serial(
    _In_  PSMBIOS_TYPE1 Header,
    _In_  PCSTR         NewSerial,
    _In_  PUCHAR        TableBase,
    _In_  ULONG         TableSize,
    _Out_ PVOID*        OutTable,
    _Out_ PULONG        OutSize
);
