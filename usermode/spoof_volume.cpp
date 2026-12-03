// language: C++17, file: spoof_volume.cpp, target: Windows 10/11 usermode, MSVC
// Volume serial number spoofing via NtSetVolumeInformationFile

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winternl.h>
#include <iostream>
#include <cstdlib>
#include <ctime>

#pragma comment(lib, "ntdll.lib")

// FILE_FS_VOLUME_INFORMATION layout (not in public headers)
typedef struct _FILE_FS_VOLUME_INFORMATION {
    LARGE_INTEGER VolumeCreationTime;
    ULONG         VolumeSerialNumber;
    ULONG         VolumeLabelLength;
    BOOLEAN       SupportsObjects;
    WCHAR         VolumeLabel[ANYSIZE_ARRAY];
} FILE_FS_VOLUME_INFORMATION, *PFILE_FS_VOLUME_INFORMATION;

typedef NTSTATUS (NTAPI* PFN_NtSetVolumeInformationFile)(
    HANDLE               FileHandle,
    PIO_STATUS_BLOCK     IoStatusBlock,
    PVOID                FsInformation,
    ULONG                Length,
    FS_INFORMATION_CLASS FsInformationClass
);

// FileFsVolumeInformation = 1
static const FS_INFORMATION_CLASS FileFsVolumeInformation = (FS_INFORMATION_CLASS)1;

static DWORD GetCurrentVolumeSerial(wchar_t driveLetter)
{
    wchar_t root[4] = { driveLetter, L':', L'\\', L'\0' };
    DWORD serial = 0;
    GetVolumeInformationW(root, nullptr, 0, &serial, nullptr, nullptr, nullptr, 0);
    return serial;
}

static DWORD GenerateRandomSerial()
{
    srand((unsigned)time(nullptr) ^ GetTickCount());
    return ((DWORD)rand() << 16) | (DWORD)rand();
}

bool SpoofVolumeSerial(wchar_t driveLetter, DWORD newSerial)
{
    PFN_NtSetVolumeInformationFile NtSetVolumeInformationFile =
        (PFN_NtSetVolumeInformationFile)GetProcAddress(
            GetModuleHandleW(L"ntdll.dll"), "NtSetVolumeInformationFile");

    if (!NtSetVolumeInformationFile) {
        std::cerr << "NtSetVolumeInformationFile not found\n";
        return false;
    }

    wchar_t root[8] = { L'\\', L'\\', L'.', L'\\', driveLetter, L':', L'\0' };
    HANDLE hDrive = CreateFileW(
        root,
        GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        OPEN_EXISTING,
        0,
        nullptr);

    if (hDrive == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        if (err == ERROR_ACCESS_DENIED)
            std::cerr << "Access denied — run as administrator\n";
        else
            std::cerr << "Open drive failed: " << err << "\n";
        return false;
    }

    // Build FileFsVolumeInformation with 0-length label
    ULONG bufSize = sizeof(FILE_FS_VOLUME_INFORMATION) + 2;
    auto* info = (PFILE_FS_VOLUME_INFORMATION) new uint8_t[bufSize]();
    info->VolumeSerialNumber = newSerial;
    info->VolumeLabelLength  = 0;

    IO_STATUS_BLOCK iosb = { 0 };
    NTSTATUS status = NtSetVolumeInformationFile(
        hDrive, &iosb, info, bufSize, FileFsVolumeInformation);

    delete[] reinterpret_cast<uint8_t*>(info);
    CloseHandle(hDrive);

    if (status != 0) {
        std::cerr << "NtSetVolumeInformationFile failed: 0x"
                  << std::hex << status << "\n";
        return false;
    }
    return true;
}

// Standalone usage — called from main.cpp with --volume flag
int SpoofVolumeMain(wchar_t driveLetter)
{
    DWORD oldSerial = GetCurrentVolumeSerial(driveLetter);
    DWORD newSerial = GenerateRandomSerial();

    printf("[*] Drive %lc: current serial: %08lX\n", driveLetter, oldSerial);
    printf("[*] New serial: %08lX\n", newSerial);

    if (SpoofVolumeSerial(driveLetter, newSerial)) {
        DWORD verify = GetCurrentVolumeSerial(driveLetter);
        printf("[+] Verified: %08lX\n", verify);
        return 0;
    }
    return 1;
}
