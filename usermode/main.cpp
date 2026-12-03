// language: C++17, file: main.cpp, target: Windows 10/11 usermode, MSVC
// Companion CLI for HWIDSpoofer driver — sends IOCTL commands to the kernel driver

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <iostream>
#include <string>
#include <ctime>
#include <cstdlib>

// Mirror IOCTL definitions from driver.h
#define IOCTL_SPOOF_DISK    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_SPOOF_SMBIOS  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_SPOOF_MAC     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_RESTORE_ALL   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_GET_STATUS    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x804, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define SERIAL_MAX_LEN 64
#define MAC_LEN        6

#pragma pack(push, 1)
struct SpoofConfig {
    wchar_t diskSerial[SERIAL_MAX_LEN];
    wchar_t smbiosSerial[SERIAL_MAX_LEN];
    wchar_t smbiosUUID[64];
    uint8_t macAddress[MAC_LEN];
    BOOL    spoofDisk;
    BOOL    spoofSmbios;
    BOOL    spoofMac;
};

struct SpoofStatus {
    BOOL    diskSpoofed;
    BOOL    smbiosSpoofed;
    BOOL    macSpoofed;
    wchar_t currentDiskSerial[SERIAL_MAX_LEN];
    wchar_t currentSmbiosSerial[SERIAL_MAX_LEN];
    uint8_t currentMac[MAC_LEN];
};
#pragma pack(pop)

static const char* const COLOR_RED    = "\033[91m";
static const char* const COLOR_GREEN  = "\033[92m";
static const char* const COLOR_YELLOW = "\033[93m";
static const char* const COLOR_CYAN   = "\033[96m";
static const char* const COLOR_RESET  = "\033[0m";

static bool IsElevated()
{
    BOOL elevated = FALSE;
    HANDLE hToken = NULL;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken)) {
        TOKEN_ELEVATION elev;
        DWORD sz = sizeof(elev);
        if (GetTokenInformation(hToken, TokenElevation, &elev, sizeof(elev), &sz))
            elevated = elev.TokenIsElevated;
        CloseHandle(hToken);
    }
    return elevated == TRUE;
}

static HANDLE OpenDriver()
{
    HANDLE h = CreateFileW(
        L"\\\\.\\HWIDSpoofer",
        GENERIC_READ | GENERIC_WRITE,
        0, NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        NULL);
    return h;
}

static void GenerateRandomSerial(wchar_t* buf, size_t len)
{
    static const wchar_t chars[] = L"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    srand((unsigned)time(nullptr) ^ GetTickCount());
    for (size_t i = 0; i < len - 1; i++)
        buf[i] = chars[rand() % (sizeof(chars)/sizeof(wchar_t) - 1)];
    buf[len - 1] = L'\0';
}

static void GenerateRandomMac(uint8_t* mac)
{
    srand((unsigned)time(nullptr) ^ GetTickCount());
    for (int i = 0; i < 6; i++) mac[i] = (uint8_t)(rand() & 0xFF);
    // Locally administered, unicast
    mac[0] |= 0x02;
    mac[0] &= ~0x01;
}

static bool SendIoctl(HANDLE hDriver, DWORD code, void* inBuf, DWORD inLen,
                      void* outBuf, DWORD outLen, DWORD* returned)
{
    return DeviceIoControl(hDriver, code, inBuf, inLen, outBuf, outLen, returned, NULL) != 0;
}

static void PrintBanner()
{
    printf("%s"
        " _   _ _    _ ___ ____    ____                   __\n"
        "| | | | |  | |_ _|  _ \\  / ___| _ __   ___   ___/ _| ___ _ __\n"
        "| |_| | |/\\| || || | | | \\___ \\| '_ \\ / _ \\ / _ | |_ / _ \\ '__|\n"
        "|  _  |\\  /\\  /| || |_| |  ___) | |_) | (_) | (_||  _|  __/ |\n"
        "|_| |_| \\/  \\/___|____/  |____/| .__/ \\___/ \\__,_|_|  \\___|_|\n"
        "                                |_|  Windows Kernel Driver v1.0\n"
        "%s\n",
        COLOR_CYAN, COLOR_RESET);
}

static void Usage()
{
    printf("Usage: hwid-spoofer.exe [options]\n\n"
           "  --disk [serial]     Spoof disk serial (random if no serial given)\n"
           "  --smbios [serial]   Spoof SMBIOS system serial + UUID\n"
           "  --mac [XX:XX:...] Spoof all NIC MAC addresses\n"
           "  --all               Spoof everything (random values)\n"
           "  --restore           Restore original values\n"
           "  --status            Show current spoof status\n"
           "\nNote: requires driver to be loaded first (sc start HWIDSpoofer)\n");
}

int main(int argc, char* argv[])
{
    // Enable ANSI on Windows 10+
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD mode = 0;
    GetConsoleMode(hOut, &mode);
    SetConsoleMode(hOut, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);

    PrintBanner();

    if (!IsElevated()) {
        printf("%s[!] Run as administrator%s\n", COLOR_RED, COLOR_RESET);
        return 1;
    }

    if (argc < 2) { Usage(); return 0; }

    HANDLE hDriver = OpenDriver();
    if (hDriver == INVALID_HANDLE_VALUE) {
        printf("%s[!] Cannot open driver — is it loaded? (sc start HWIDSpoofer)%s\n"
               "    Error: %lu\n", COLOR_RED, COLOR_RESET, GetLastError());
        return 1;
    }

    bool doDisk   = false, doSmbios = false, doMac = false, doAll = false;
    bool doRestore = false, doStatus = false;
    wchar_t diskSerial[SERIAL_MAX_LEN]   = { 0 };
    wchar_t smbiosSerial[SERIAL_MAX_LEN] = { 0 };
    uint8_t macBytes[6]                  = { 0 };
    bool macSpecified                    = false;

    for (int i = 1; i < argc; i++)
    {
        std::string arg = argv[i];
        if (arg == "--all")     { doAll   = true; }
        if (arg == "--restore") { doRestore = true; }
        if (arg == "--status")  { doStatus = true; }
        if (arg == "--disk") {
            doDisk = true;
            if (i + 1 < argc && argv[i+1][0] != '-') {
                mbstowcs(diskSerial, argv[++i], SERIAL_MAX_LEN - 1);
            }
        }
        if (arg == "--smbios") {
            doSmbios = true;
            if (i + 1 < argc && argv[i+1][0] != '-') {
                mbstowcs(smbiosSerial, argv[++i], SERIAL_MAX_LEN - 1);
            }
        }
        if (arg == "--mac") {
            doMac = true;
            if (i + 1 < argc && argv[i+1][0] != '-') {
                // Parse XX:XX:XX:XX:XX:XX
                unsigned int m[6] = { 0 };
                sscanf_s(argv[++i], "%02X:%02X:%02X:%02X:%02X:%02X",
                         &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]);
                for (int j = 0; j < 6; j++) macBytes[j] = (uint8_t)m[j];
                macSpecified = true;
            }
        }
    }

    if (doAll) { doDisk = doSmbios = doMac = true; }

    DWORD returned = 0;

    if (doStatus)
    {
        SpoofStatus st = { 0 };
        if (SendIoctl(hDriver, IOCTL_GET_STATUS, nullptr, 0, &st, sizeof(st), &returned)) {
            printf("%s[*] Status:%s\n", COLOR_CYAN, COLOR_RESET);
            printf("  Disk spoofed:   %s\n", st.diskSpoofed   ? "YES" : "no");
            printf("  SMBIOS spoofed: %s\n", st.smbiosSpoofed ? "YES" : "no");
            printf("  MAC spoofed:    %s\n", st.macSpoofed    ? "YES" : "no");
        }
    }

    if (doDisk)
    {
        SpoofConfig cfg = { 0 };
        cfg.spoofDisk = TRUE;
        if (diskSerial[0] == L'\0')
            GenerateRandomSerial(diskSerial, 20);
        wcscpy_s(cfg.diskSerial, diskSerial);

        printf("%s[*] Spoofing disk serial: %ls%s\n", COLOR_YELLOW, diskSerial, COLOR_RESET);
        if (SendIoctl(hDriver, IOCTL_SPOOF_DISK, &cfg, sizeof(cfg), nullptr, 0, &returned))
            printf("%s[+] Disk serial spoof active%s\n", COLOR_GREEN, COLOR_RESET);
        else
            printf("%s[!] Disk spoof failed: %lu%s\n", COLOR_RED, GetLastError(), COLOR_RESET);
    }

    if (doSmbios)
    {
        SpoofConfig cfg = { 0 };
        cfg.spoofSmbios = TRUE;
        if (smbiosSerial[0] == L'\0')
            GenerateRandomSerial(smbiosSerial, 12);
        wcscpy_s(cfg.smbiosSerial, smbiosSerial);

        printf("%s[*] Spoofing SMBIOS serial: %ls%s\n", COLOR_YELLOW, smbiosSerial, COLOR_RESET);
        if (SendIoctl(hDriver, IOCTL_SPOOF_SMBIOS, &cfg, sizeof(cfg), nullptr, 0, &returned))
            printf("%s[+] SMBIOS patched (reboot to apply)%s\n", COLOR_GREEN, COLOR_RESET);
        else
            printf("%s[!] SMBIOS spoof failed: %lu%s\n", COLOR_RED, GetLastError(), COLOR_RESET);
    }

    if (doMac)
    {
        SpoofConfig cfg = { 0 };
        cfg.spoofMac = TRUE;
        if (!macSpecified)
            GenerateRandomMac(cfg.macAddress);
        else
            memcpy(cfg.macAddress, macBytes, 6);

        printf("%s[*] Spoofing MACs (disable/re-enable NICs after)%s\n", COLOR_YELLOW, COLOR_RESET);
        if (SendIoctl(hDriver, IOCTL_SPOOF_MAC, &cfg, sizeof(cfg), nullptr, 0, &returned))
            printf("%s[+] MAC addresses written to registry%s\n", COLOR_GREEN, COLOR_RESET);
        else
            printf("%s[!] MAC spoof failed: %lu%s\n", COLOR_RED, GetLastError(), COLOR_RESET);
    }

    if (doRestore)
    {
        printf("%s[*] Restoring original values...%s\n", COLOR_YELLOW, COLOR_RESET);
        if (SendIoctl(hDriver, IOCTL_RESTORE_ALL, nullptr, 0, nullptr, 0, &returned))
            printf("%s[+] Restored%s\n", COLOR_GREEN, COLOR_RESET);
        else
            printf("%s[!] Restore failed: %lu%s\n", COLOR_RED, GetLastError(), COLOR_RESET);
    }

    CloseHandle(hDriver);
    return 0;
}
