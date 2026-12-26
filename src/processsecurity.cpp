#include "processsecurity.h"

#include <windows.h>
#include <ntsecapi.h>
#include <sddl.h>
#include <softpub.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <mscat.h>
#include <wtsapi32.h>
#include <appmodel.h>

#include <cstring>
#include <iterator>
#include <vector>

#include <QCoreApplication>
#include <QStringList>

namespace
{

// Process identifier of the System Idle Process
constexpr quint32 IDLE_PROCESS_PID = 0;

// SID of the LocalSystem account
constexpr char SYSTEM_SID[] = "S-1-5-18";

// Account name of the LocalSystem account
constexpr char SYSTEM_NAME[] = "NT AUTHORITY\\SYSTEM";

// Text that marks a Microsoft company name or signer
constexpr char MICROSOFT_MARK[] = "Microsoft";

// Integrity level of the System label (kernel processes)
constexpr int SYSTEM_INTEGRITY_RID = 0x4000;

// First subauthority of domain and local machine account SIDs (S-1-5-21-...)
constexpr DWORD DOMAIN_SUBAUTHORITY = 21;

/*
 * Converts a binary SID to its text form.
 *
 * Parameters:
 * - sid_ptr: SID to convert.
 *
 * Returns: SID text, e.g. "S-1-5-18" (empty on failure).
 */
QString sidToString(PSID sid_ptr)
{
    LPWSTR text_ptr = nullptr;

    if (sid_ptr == nullptr || !ConvertSidToStringSidW(sid_ptr, &text_ptr))
    {
        return QString();
    }

    const QString text = QString::fromWCharArray(text_ptr);
    LocalFree(text_ptr);

    return text;
}

/*
 * Reads one variable-size information class of a token.
 *
 * Parameters:
 * - token: Token opened with TOKEN_QUERY.
 * - information_class: Information to read.
 *
 * Returns: Raw information (empty on failure).
 */
std::vector<BYTE> tokenInformation(HANDLE token, TOKEN_INFORMATION_CLASS information_class)
{
    DWORD length = 0;
    GetTokenInformation(token, information_class, nullptr, 0, &length);

    if (length == 0)
    {
        return std::vector<BYTE>();
    }

    std::vector<BYTE> buffer(length);

    if (!GetTokenInformation(token, information_class, buffer.data(), length, &length))
    {
        return std::vector<BYTE>();
    }

    return buffer;
}

/*
 * Reads one string of the current terminal services session.
 *
 * Parameters:
 * - info_class: WTSUserName or WTSDomainName.
 *
 * Returns: Value (empty on failure).
 */
QString currentSessionString(WTS_INFO_CLASS info_class)
{
    LPWSTR value_ptr = nullptr;
    DWORD bytes = 0;

    if (!WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, info_class,
                                     &value_ptr, &bytes))
    {
        return QString();
    }

    const QString value = QString::fromWCharArray(value_ptr);
    WTSFreeMemory(value_ptr);

    return value;
}

/*
 * Returns the name of the signer of a file verified by WinVerifyTrust().
 *
 * Parameters:
 * - state_data: hWVTStateData of a successful WTD_STATEACTION_VERIFY call.
 *
 * Returns: Simple display name of the signing certificate (empty on failure).
 */
QString signerName(HANDLE state_data)
{
    CRYPT_PROVIDER_DATA *provider_data_ptr = WTHelperProvDataFromStateData(state_data);

    if (provider_data_ptr == nullptr)
    {
        return QString();
    }

    CRYPT_PROVIDER_SGNR *signer_ptr = WTHelperGetProvSignerFromChain(provider_data_ptr, 0, FALSE, 0);

    if (signer_ptr == nullptr)
    {
        return QString();
    }

    CRYPT_PROVIDER_CERT *cert_ptr = WTHelperGetProvCertFromChain(signer_ptr, 0);

    if (cert_ptr == nullptr || cert_ptr->pCert == nullptr)
    {
        return QString();
    }

    wchar_t name[256];
    const DWORD length = CertGetNameStringW(cert_ptr->pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0,
                                            nullptr, name, static_cast<DWORD>(std::size(name)));

    if (length <= 1)
    {
        return QString();
    }

    return QString::fromWCharArray(name).trimmed();
}

/*
 * Runs an offline Authenticode check: no user interface, no revocation
 * check and no downloads (only locally cached certificates and lists).
 *
 * Parameters:
 * - data: Prepared trust data (union choice and its member are set).
 * - signer: Receives the signer name when the check succeeds.
 *
 * Returns: Result of WinVerifyTrust() (ERROR_SUCCESS when trusted).
 */
LONG runOfflineTrustCheck(WINTRUST_DATA &data, QString &signer)
{
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    data.cbStruct = sizeof(data);
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = WTD_REVOKE_NONE;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;

    const LONG status = WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &action, &data);

    if (status == ERROR_SUCCESS)
    {
        signer = signerName(data.hWVTStateData);
    }

    data.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &action, &data);

    return status;
}

/*
 * Verifies the signature embedded in a file.
 *
 * Parameters:
 * - path: Full path of the file.
 * - signer: Receives the signer name when the file is trusted.
 *
 * Returns: Result of WinVerifyTrust().
 */
LONG verifyEmbeddedSignature(const QString &path, QString &signer)
{
    WINTRUST_FILE_INFO file_info = {};
    file_info.cbStruct = sizeof(file_info);
    file_info.pcwszFilePath = reinterpret_cast<LPCWSTR>(path.utf16());

    WINTRUST_DATA data = {};
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.pFile = &file_info;

    return runOfflineTrustCheck(data, signer);
}

// CryptCATAdminAcquireContext2() (not in the MinGW import library)
using AcquireContext2Function = BOOL(WINAPI *)(HCATADMIN *, const GUID *, PCWSTR,
                                               PCCERT_STRONG_SIGN_PARA, DWORD);

// CryptCATAdminCalcHashFromFileHandle2() (not in the MinGW import library)
using CalcHash2Function = BOOL(WINAPI *)(HCATADMIN, HANDLE, DWORD *, BYTE *, DWORD);

// Catalog functions of Windows 8 and later, loaded from wintrust.dll.
struct CatalogFunctions
{
    // Acquires a catalog context for a hash algorithm
    AcquireContext2Function acquire_context_ptr = nullptr;

    // Calculates the hash of a file for a catalog context
    CalcHash2Function calc_hash_ptr = nullptr;
};

/*
 * Loads the catalog functions that the MinGW import library lacks.
 *
 * Returns: Function pointers (nullptr when not available).
 */
const CatalogFunctions &catalogFunctions()
{
    static const CatalogFunctions functions = []()
    {
        CatalogFunctions loaded;
        HMODULE module = GetModuleHandleW(L"wintrust.dll");

        if (module == nullptr)
        {
            module = LoadLibraryExW(L"wintrust.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        }

        if (module != nullptr)
        {
            loaded.acquire_context_ptr = reinterpret_cast<AcquireContext2Function>(
                reinterpret_cast<void *>(GetProcAddress(module, "CryptCATAdminAcquireContext2")));
            loaded.calc_hash_ptr = reinterpret_cast<CalcHash2Function>(
                reinterpret_cast<void *>(GetProcAddress(module, "CryptCATAdminCalcHashFromFileHandle2")));
        }

        return loaded;
    }();

    return functions;
}

/*
 * Verifies a file signed through a security catalog (most Windows system
 * files). SHA-256 catalogs are searched first, then SHA-1 catalogs.
 *
 * Parameters:
 * - path: Full path of the file.
 * - signer: Receives the signer name when the file is trusted.
 * - found: Receives true when a catalog containing the file was found.
 *
 * Returns: Result of WinVerifyTrust() for the catalog (only valid when found).
 */
LONG verifyCatalogSignature(const QString &path, QString &signer, bool &found)
{
    found = false;
    const CatalogFunctions &functions = catalogFunctions();

    if (functions.acquire_context_ptr == nullptr || functions.calc_hash_ptr == nullptr)
    {
        return TRUST_E_NOSIGNATURE;
    }

    HANDLE file = CreateFileW(reinterpret_cast<LPCWSTR>(path.utf16()), GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);

    if (file == INVALID_HANDLE_VALUE)
    {
        return static_cast<LONG>(GetLastError());
    }

    LONG status = TRUST_E_NOSIGNATURE;
    const wchar_t *algorithms_ptr[] = {L"SHA256", nullptr};

    for (const wchar_t *algorithm_ptr : algorithms_ptr)
    {
        HCATADMIN cat_admin = nullptr;

        if (!functions.acquire_context_ptr(&cat_admin, nullptr, algorithm_ptr, nullptr, 0))
        {
            continue;
        }

        SetFilePointer(file, 0, nullptr, FILE_BEGIN);
        DWORD hash_size = 0;
        functions.calc_hash_ptr(cat_admin, file, &hash_size, nullptr, 0);
        std::vector<BYTE> hash(hash_size);

        if (hash_size > 0
            && functions.calc_hash_ptr(cat_admin, file, &hash_size, hash.data(), 0))
        {
            HCATINFO cat_info = CryptCATAdminEnumCatalogFromHash(cat_admin, hash.data(), hash_size,
                                                                 0, nullptr);

            if (cat_info != nullptr)
            {
                CATALOG_INFO catalog = {};
                catalog.cbStruct = sizeof(catalog);

                if (CryptCATCatalogInfoFromContext(cat_info, &catalog, 0))
                {
                    const QString member_tag = QString::fromLatin1(
                        QByteArray(reinterpret_cast<const char *>(hash.data()),
                                   static_cast<int>(hash_size)).toHex().toUpper());

                    WINTRUST_CATALOG_INFO catalog_info = {};
                    catalog_info.cbStruct = sizeof(catalog_info);
                    catalog_info.pcwszCatalogFilePath = catalog.wszCatalogFile;
                    catalog_info.pcwszMemberFilePath = reinterpret_cast<LPCWSTR>(path.utf16());
                    catalog_info.pcwszMemberTag = reinterpret_cast<LPCWSTR>(member_tag.utf16());
                    catalog_info.hMemberFile = file;
                    catalog_info.pbCalculatedFileHash = hash.data();
                    catalog_info.cbCalculatedFileHash = hash_size;
                    catalog_info.hCatAdmin = cat_admin;

                    WINTRUST_DATA data = {};
                    data.dwUnionChoice = WTD_CHOICE_CATALOG;
                    data.pCatalog = &catalog_info;
                    status = runOfflineTrustCheck(data, signer);
                    found = true;
                }

                CryptCATAdminReleaseCatalogContext(cat_admin, cat_info, 0);
            }
        }

        CryptCATAdminReleaseContext(cat_admin, 0);

        if (found)
        {
            break;
        }
    }

    CloseHandle(file);

    return status;
}

/*
 * Describes a failed signature check.
 *
 * Parameters:
 * - status: Result of WinVerifyTrust().
 *
 * Returns: Explanation for the user.
 */
QString trustFailureText(LONG status)
{
    switch (status)
    {

    case TRUST_E_NOSIGNATURE:
    case TRUST_E_SUBJECT_FORM_UNKNOWN:
    case TRUST_E_PROVIDER_UNKNOWN:
        return QCoreApplication::translate("ProcessSecurity", "Executable is not signed");

    case TRUST_E_BAD_DIGEST:
        return QCoreApplication::translate("ProcessSecurity", "Executable was changed after it was signed");

    case TRUST_E_EXPLICIT_DISTRUST:
        return QCoreApplication::translate("ProcessSecurity", "Signer is explicitly distrusted");

    case CERT_E_UNTRUSTEDROOT:
    case CERT_E_UNTRUSTEDTESTROOT:
        return QCoreApplication::translate("ProcessSecurity", "Signed with a certificate that is not trusted");

    case CERT_E_CHAINING:
        return QCoreApplication::translate("ProcessSecurity",
                    "Signing certificate cannot be traced to a trusted root offline");

    case CERT_E_EXPIRED:
        return QCoreApplication::translate("ProcessSecurity",
                    "Signing certificate expired and the signature has no timestamp");

    case CERT_E_REVOKED:
        return QCoreApplication::translate("ProcessSecurity", "Signing certificate was revoked");

    case CRYPT_E_SECURITY_SETTINGS:
        return QCoreApplication::translate("ProcessSecurity", "Signature blocked by the security settings");

    default:
        return QCoreApplication::translate("ProcessSecurity", "Signature is not valid (0x%1)")
            .arg(static_cast<quint32>(status), 8, 16, QLatin1Char('0'));
    }
}

// GetPackageFullName() (loaded at run time, not in all import libraries)
using GetPackageFullNameFunction = LONG(WINAPI *)(HANDLE, UINT32 *, PWSTR);

// GetPackagePathByFullName() (loaded at run time)
using GetPackagePathFunction = LONG(WINAPI *)(PCWSTR, UINT32 *, PWSTR);

// GetPackageId() (loaded at run time)
using GetPackageIdFunction = LONG(WINAPI *)(HANDLE, UINT32 *, BYTE *);

// Identity of the app package a process belongs to.
struct PackageIdentity
{
    // Folder the package is installed in (empty when not packaged)
    QString path;

    // Package name, e.g. "Microsoft.WidgetsPlatformRuntime"
    QString name;

    // Common name of the package publisher, e.g. "Microsoft Corporation"
    QString publisher;
};

/*
 * Returns the value of the CN attribute of a distinguished name.
 *
 * Parameters:
 * - distinguished_name: e.g. "CN=Microsoft Corporation, O=..., C=US".
 *
 * Returns: Common name, or the whole text when it has no CN attribute.
 */
QString commonName(const QString &distinguished_name)
{
    const QStringList parts = distinguished_name.split(QLatin1Char(','));

    for (const QString &part : parts)
    {
        const QString trimmed = part.trimmed();

        if (trimmed.startsWith(QLatin1String("CN="), Qt::CaseInsensitive))
        {
            QString value = trimmed.mid(3).trimmed();

            if (value.size() >= 2 && value.startsWith(QLatin1Char('"'))
                && value.endsWith(QLatin1Char('"')))
            {
                value = value.mid(1, value.size() - 2);
            }

            return value;
        }
    }

    return distinguished_name.trimmed();
}

/*
 * Reads the app package (Microsoft Store / MSIX) identity of a process.
 *
 * Parameters:
 * - process: Process handle opened with PROCESS_QUERY_LIMITED_INFORMATION.
 *
 * Returns: Package identity (empty path when the process is not packaged).
 */
PackageIdentity packageOfProcess(HANDLE process)
{
    PackageIdentity identity;
    HMODULE kernel = GetModuleHandleW(L"kernel32.dll");

    if (kernel == nullptr)
    {
        return identity;
    }

    const auto full_name_function_ptr = reinterpret_cast<GetPackageFullNameFunction>(
        reinterpret_cast<void *>(GetProcAddress(kernel, "GetPackageFullName")));
    const auto path_function_ptr = reinterpret_cast<GetPackagePathFunction>(
        reinterpret_cast<void *>(GetProcAddress(kernel, "GetPackagePathByFullName")));
    const auto id_function_ptr = reinterpret_cast<GetPackageIdFunction>(
        reinterpret_cast<void *>(GetProcAddress(kernel, "GetPackageId")));

    if (full_name_function_ptr == nullptr || path_function_ptr == nullptr || id_function_ptr == nullptr)
    {
        return identity;
    }

    wchar_t full_name[512];
    UINT32 full_name_length = static_cast<UINT32>(std::size(full_name));

    if (full_name_function_ptr(process, &full_name_length, full_name) != ERROR_SUCCESS)
    {
        return identity;
    }

    wchar_t path[MAX_PATH * 2];
    UINT32 path_length = static_cast<UINT32>(std::size(path));

    if (path_function_ptr(full_name, &path_length, path) != ERROR_SUCCESS)
    {
        return identity;
    }

    UINT32 id_length = 0;
    id_function_ptr(process, &id_length, nullptr);
    std::vector<BYTE> id_buffer(id_length);

    if (id_length == 0 || id_function_ptr(process, &id_length, id_buffer.data()) != ERROR_SUCCESS)
    {
        return identity;
    }

    const auto *id_ptr = reinterpret_cast<const PACKAGE_ID *>(id_buffer.data());
    identity.path = QString::fromWCharArray(path);
    identity.name = id_ptr->name != nullptr ? QString::fromWCharArray(id_ptr->name) : QString();
    identity.publisher = id_ptr->publisher != nullptr
                             ? commonName(QString::fromWCharArray(id_ptr->publisher))
                             : QString();

    return identity;
}

}  // namespace

/*
 * Enables SeDebugPrivilege for Mund, so it can open the processes of all
 * users and services. Works only when Mund runs with administrator rights.
 *
 * Returns: True when the privilege is enabled.
 */
bool enableDebugPrivilege()
{
    HANDLE token = nullptr;

    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token))
    {
        return false;
    }

    TOKEN_PRIVILEGES privileges = {};
    privileges.PrivilegeCount = 1;
    privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    bool enabled = false;

    if (LookupPrivilegeValueW(nullptr, L"SeDebugPrivilege", &privileges.Privileges[0].Luid))
    {
        // AdjustTokenPrivileges() also succeeds when the privilege is not
        // held; ERROR_NOT_ALL_ASSIGNED tells that case apart.
        enabled = AdjustTokenPrivileges(token, FALSE, &privileges, sizeof(privileges), nullptr,
                                        nullptr)
                  && GetLastError() == ERROR_SUCCESS;
    }

    CloseHandle(token);

    return enabled;
}

/*
 * Tells whether Mund runs with administrator rights.
 *
 * Returns: True when the token of Mund is elevated.
 */
bool isCurrentProcessElevated()
{
    HANDLE token = nullptr;

    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
    {
        return false;
    }

    TOKEN_ELEVATION elevation = {};
    DWORD length = 0;
    const bool elevated = GetTokenInformation(token, TokenElevation, &elevation,
                                              sizeof(elevation), &length)
                          && elevation.TokenIsElevated != 0;
    CloseHandle(token);

    return elevated;
}

/*
 * Reads the local information needed to resolve account names offline: the
 * account domain SID of this computer and the user running Mund.
 */
ProcessSecurity::ProcessSecurity()
{
    LSA_OBJECT_ATTRIBUTES attributes = {};
    LSA_HANDLE policy = nullptr;

    if (LsaOpenPolicy(nullptr, &attributes, POLICY_VIEW_LOCAL_INFORMATION, &policy) == 0)
    {
        void *buffer_ptr = nullptr;

        if (LsaQueryInformationPolicy(policy, PolicyAccountDomainInformation, &buffer_ptr) == 0)
        {
            const auto *domain_ptr = static_cast<POLICY_ACCOUNT_DOMAIN_INFO *>(buffer_ptr);

            if (domain_ptr->DomainSid != nullptr && IsValidSid(domain_ptr->DomainSid))
            {
                m_machine_sid = QByteArray(static_cast<const char *>(domain_ptr->DomainSid),
                                           static_cast<int>(GetLengthSid(domain_ptr->DomainSid)));
            }

            LsaFreeMemory(buffer_ptr);
        }

        LsaClose(policy);
    }

    HANDLE token = nullptr;

    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
    {
        const std::vector<BYTE> user = tokenInformation(token, TokenUser);

        if (!user.empty())
        {
            m_own_sid = sidToString(reinterpret_cast<const TOKEN_USER *>(user.data())->User.Sid);
        }

        CloseHandle(token);
    }

    const QString user_name = currentSessionString(WTSUserName);
    const QString domain_name = currentSessionString(WTSDomainName);

    if (!user_name.isEmpty())
    {
        m_own_name = domain_name.isEmpty() ? user_name : domain_name + QLatin1Char('\\') + user_name;
    }

    wchar_t system_dir[MAX_PATH];
    const UINT length = GetSystemDirectoryW(system_dir, MAX_PATH);

    if (length > 0 && length < MAX_PATH)
    {
        m_kernel_path = QString::fromWCharArray(system_dir, static_cast<int>(length))
                        + QStringLiteral("\\ntoskrnl.exe");
    }
}

/*
 * Prepares a scan: reads the user SID of every process from the terminal
 * services API. It also covers processes whose token cannot be opened and is
 * used to cross-check the token.
 */
void ProcessSecurity::beginScan()
{
    m_wts_sids.clear();
    WTS_PROCESS_INFOW *processes_ptr = nullptr;
    DWORD count = 0;

    if (!WTSEnumerateProcessesW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &processes_ptr, &count))
    {
        return;
    }

    for (DWORD i = 0; i < count; ++i)
    {
        if (processes_ptr[i].pUserSid != nullptr)
        {
            m_wts_sids.insert(processes_ptr[i].ProcessId, sidToString(processes_ptr[i].pUserSid));
        }
    }

    WTSFreeMemory(processes_ptr);
}

/*
 * Fills the account, integrity, elevation and verification details of a
 * process.
 *
 * Parameters:
 * - info: Process to complete (pid, path and name must be set).
 * - process_handle_ptr: Process handle opened with
 *   PROCESS_QUERY_LIMITED_INFORMATION, or nullptr when it cannot be opened.
 * - kernel_process: True for processes created by the kernel itself that
 *   have no executable file (System Idle Process, System, Registry, ...).
 * - company: Company name from the version resource of the executable.
 */
void ProcessSecurity::inspect(ProcessInfo &info, void *process_handle_ptr, bool kernel_process,
                              const QString &company)
{
    readToken(info, process_handle_ptr);
    const QString wts_sid = m_wts_sids.value(info.pid);

    if (info.userSid.isEmpty() && !wts_sid.isEmpty())
    {
        PSID sid_ptr = nullptr;

        if (ConvertStringSidToSidW(reinterpret_cast<LPCWSTR>(wts_sid.utf16()), &sid_ptr))
        {
            info.userSid = wts_sid;
            info.user = accountName(sid_ptr, wts_sid);
            LocalFree(sid_ptr);
        }
    }

    if (kernel_process)
    {
        if (info.userSid.isEmpty())
        {
            info.userSid = QString::fromLatin1(SYSTEM_SID);
            info.user = QString::fromLatin1(SYSTEM_NAME);
        }

        if (info.integrityLevel == PROCESS_INTEGRITY_UNKNOWN)
        {
            info.integrityLevel = SYSTEM_INTEGRITY_RID;
        }
    }

    // Executable signature (the kernel image for kernel processes)
    const QString file_path = kernel_process ? m_kernel_path : info.path;

    if (file_path.isEmpty())
    {
        info.verifyStatus = VerifyStatus::Unknown;
        info.verifyDetail = QCoreApplication::translate("ProcessSecurity", "Executable path is not accessible");

        return;
    }

    const SignatureResult signature = verifyFile(file_path);
    info.verifyStatus = signature.status;
    info.signer = signature.signer;
    info.trustError = signature.trust_error;
    info.fileMissing = signature.file_missing;
    info.verifyDetail = kernel_process
                        ? QCoreApplication::translate("ProcessSecurity", "Windows kernel process - %1 (ntoskrnl.exe)")
                              .arg(signature.detail)
                        : signature.detail;

    // Files of Microsoft Store (MSIX) apps are not signed one by one: Windows
    // verifies the package signature at installation and keeps the files in
    // the protected WindowsApps folder. Accepted only when the executable is
    // inside the folder of the package the process belongs to.
    if (signature.not_signed && process_handle_ptr != nullptr)
    {
        const PackageIdentity package = packageOfProcess(static_cast<HANDLE>(process_handle_ptr));

        if (!package.path.isEmpty()
            && info.path.startsWith(package.path + QLatin1Char('\\'), Qt::CaseInsensitive))
        {
            info.verifyStatus = VerifyStatus::Ok;
            info.signer = package.publisher;
            info.trustError = 0;
            info.verifyDetail = QCoreApplication::translate("ProcessSecurity",
                        "App package %1 by %2 (package signature verified "
                        "by Windows at installation)")
                                    .arg(package.name, package.publisher);
        }
    }

    if (info.verifyStatus != VerifyStatus::Ok)
    {
        return;
    }

    // A program that claims to come from Microsoft must be signed by it.
    const QLatin1String microsoft(MICROSOFT_MARK);

    if (company.contains(microsoft, Qt::CaseInsensitive)
        && !info.signer.contains(microsoft, Qt::CaseInsensitive))
    {
        info.verifyStatus = VerifyStatus::NotOk;
        info.verifyDetail = QCoreApplication::translate("ProcessSecurity",
                    "Claims to be from \"%1\" but is signed by \"%2\"")
                                .arg(company, info.signer);

        return;
    }

    // The account of the token and of the terminal services API must agree.
    if (!wts_sid.isEmpty() && !info.userSid.isEmpty() && wts_sid != info.userSid)
    {
        info.verifyStatus = VerifyStatus::NotOk;
        info.accountMismatch = true;
        info.verifyDetail = QCoreApplication::translate("ProcessSecurity",
                    "Account mismatch: token %1, session list %2")
                                .arg(info.userSid, wts_sid);
    }
}

/*
 * Reads the account, integrity level and elevation from the process token.
 *
 * Parameters:
 * - info: Process to complete.
 * - process_handle_ptr: Process handle, or nullptr.
 */
void ProcessSecurity::readToken(ProcessInfo &info, void *process_handle_ptr)
{
    HANDLE token = nullptr;

    if (process_handle_ptr == nullptr || info.pid == IDLE_PROCESS_PID
        || !OpenProcessToken(static_cast<HANDLE>(process_handle_ptr), TOKEN_QUERY, &token))
    {
        return;
    }

    const std::vector<BYTE> user = tokenInformation(token, TokenUser);

    if (!user.empty())
    {
        PSID sid_ptr = reinterpret_cast<const TOKEN_USER *>(user.data())->User.Sid;
        info.userSid = sidToString(sid_ptr);
        info.user = accountName(sid_ptr, info.userSid);
    }

    const std::vector<BYTE> label = tokenInformation(token, TokenIntegrityLevel);

    if (!label.empty())
    {
        PSID label_sid_ptr = reinterpret_cast<const TOKEN_MANDATORY_LABEL *>(label.data())->Label.Sid;
        const UCHAR count = *GetSidSubAuthorityCount(label_sid_ptr);

        if (count > 0)
        {
            info.integrityLevel = static_cast<int>(*GetSidSubAuthority(label_sid_ptr, count - 1));
        }
    }

    DWORD app_container = 0;
    DWORD length = 0;

    if (GetTokenInformation(token, TokenIsAppContainer, &app_container, sizeof(app_container),
                            &length))
    {
        info.appContainer = app_container != 0;
    }

    TOKEN_ELEVATION elevation = {};

    if (GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &length))
    {
        info.elevated = elevation.TokenIsElevated != 0 ? 1 : 0;
    }

    CloseHandle(token);
}

/*
 * Returns the account name of a SID without contacting other computers:
 * local and built-in accounts are resolved by the local security authority,
 * the user running Mund by its session; other (domain) accounts stay
 * unresolved.
 *
 * Parameters:
 * - sid_ptr: Binary SID.
 * - sid_text: Same SID in text form (cache key).
 *
 * Returns: "DOMAIN\name", or an empty string when not resolvable offline.
 */
QString ProcessSecurity::accountName(void *sid_ptr, const QString &sid_text)
{
    const auto cached = m_account_names.constFind(sid_text);

    if (cached != m_account_names.constEnd())
    {
        return *cached;
    }

    QString name;

    if (isLocalSid(sid_ptr))
    {
        wchar_t account[256];
        wchar_t domain[256];
        DWORD account_length = static_cast<DWORD>(std::size(account));
        DWORD domain_length = static_cast<DWORD>(std::size(domain));
        SID_NAME_USE use;

        if (LookupAccountSidW(nullptr, static_cast<PSID>(sid_ptr), account, &account_length, domain,
                              &domain_length, &use))
        {
            name = domain_length > 0
                       ? QString::fromWCharArray(domain) + QLatin1Char('\\')
                             + QString::fromWCharArray(account)
                       : QString::fromWCharArray(account);
        }
    }

    if (name.isEmpty() && sid_text == m_own_sid)
    {
        name = m_own_name;
    }

    m_account_names.insert(sid_text, name);

    return name;
}

/*
 * Tells whether a SID can be resolved by this computer alone: built-in and
 * service accounts, and the local accounts of this computer.
 *
 * Parameters:
 * - sid_ptr: Binary SID.
 *
 * Returns: True for local SIDs, false for domain or cloud accounts.
 */
bool ProcessSecurity::isLocalSid(void *sid_ptr) const
{
    PSID psid_ptr = static_cast<PSID>(sid_ptr);

    if (psid_ptr == nullptr || !IsValidSid(psid_ptr))
    {
        return false;
    }

    const SID_IDENTIFIER_AUTHORITY *authority_ptr = GetSidIdentifierAuthority(psid_ptr);
    const SID_IDENTIFIER_AUTHORITY nt_authority = SECURITY_NT_AUTHORITY;

    if (memcmp(authority_ptr, &nt_authority, sizeof(nt_authority)) != 0)
    {
        // World, local and creator SIDs (S-1-1, S-1-2, S-1-3) are built in;
        // everything else (e.g. Microsoft Entra ID S-1-12) is not local.
        return authority_ptr->Value[0] == 0 && authority_ptr->Value[1] == 0
               && authority_ptr->Value[2] == 0 && authority_ptr->Value[3] == 0
               && authority_ptr->Value[4] == 0 && authority_ptr->Value[5] >= 1
               && authority_ptr->Value[5] <= 3;
    }

    if (*GetSidSubAuthorityCount(psid_ptr) == 0 || *GetSidSubAuthority(psid_ptr, 0) != DOMAIN_SUBAUTHORITY)
    {
        // NT AUTHORITY, NT SERVICE, Window Manager, Font Driver Host, ...
        return true;
    }

    BOOL equal = FALSE;

    if (m_machine_sid.isEmpty())
    {
        return false;
    }

    return EqualDomainSid(psid_ptr, const_cast<char *>(m_machine_sid.constData()), &equal) && equal;
}

/*
 * Explains a checked signature in the current language. Called for every
 * scan, so the text follows a language change although results are cached.
 *
 * Parameters:
 * - result: Verification result with status OK or NOT OK.
 *
 * Returns: Explanation for the user.
 */
QString ProcessSecurity::signatureText(const SignatureResult &result)
{
    if (result.status != VerifyStatus::Ok)
    {
        return trustFailureText(static_cast<LONG>(result.trust_error));
    }

    if (result.signer.isEmpty())
    {
        return QCoreApplication::translate("ProcessSecurity", "Validly signed");
    }

    return result.catalog ? QCoreApplication::translate("ProcessSecurity",
                "Signed by %1 (catalog)").arg(result.signer)
                          : QCoreApplication::translate("ProcessSecurity", "Signed by %1").arg(result.signer);
}

/*
 * Verifies the Authenticode signature of an executable (embedded or through
 * a security catalog). Results are cached until the file changes.
 *
 * Parameters:
 * - path: Full path of the executable.
 *
 * Returns: Verification result.
 */
ProcessSecurity::SignatureResult ProcessSecurity::verifyFile(const QString &path)
{
    WIN32_FILE_ATTRIBUTE_DATA attributes = {};

    if (!GetFileAttributesExW(reinterpret_cast<LPCWSTR>(path.utf16()), GetFileExInfoStandard,
                              &attributes))
    {
        const DWORD error = GetLastError();
        SignatureResult missing;

        if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND)
        {
            missing.status = VerifyStatus::NotOk;
            missing.detail = QCoreApplication::translate("ProcessSecurity",
                        "Executable file no longer exists on disk");
            missing.file_missing = true;
        }
        else
        {
            missing.detail = QCoreApplication::translate("ProcessSecurity", "Executable file cannot be read");
        }

        return missing;
    }

    const quint64 write_time = (static_cast<quint64>(attributes.ftLastWriteTime.dwHighDateTime) << 32)
                               | attributes.ftLastWriteTime.dwLowDateTime;
    const quint64 size = (static_cast<quint64>(attributes.nFileSizeHigh) << 32)
                         | attributes.nFileSizeLow;
    const auto cached = m_signatures.constFind(path);

    if (cached != m_signatures.constEnd() && cached->write_time == write_time
        && cached->size == size)
    {
        SignatureResult known = cached->result;
        known.detail = signatureText(known);

        return known;
    }

    SignatureResult result;
    QString signer;
    LONG status = verifyEmbeddedSignature(path, signer);
    bool catalog = false;

    if (status == TRUST_E_NOSIGNATURE || status == TRUST_E_SUBJECT_FORM_UNKNOWN
        || status == TRUST_E_PROVIDER_UNKNOWN)
    {
        bool found = false;
        const LONG catalog_status = verifyCatalogSignature(path, signer, found);

        if (found)
        {
            status = catalog_status;
            catalog = true;
        }
    }

    result.trust_error = static_cast<quint32>(status);

    if (status == ERROR_SUCCESS)
    {
        result.status = VerifyStatus::Ok;
        result.signer = signer;
        result.catalog = catalog;
    }
    else if (status > 0 && status < 0x10000)
    {
        // A plain Windows error code: the file could not be read.
        result.trust_error = 0;
        result.detail = QCoreApplication::translate("ProcessSecurity",
                    "Executable file cannot be read (error %1)").arg(status);
    }
    else
    {
        result.status = VerifyStatus::NotOk;
        result.not_signed = status == TRUST_E_NOSIGNATURE || status == TRUST_E_SUBJECT_FORM_UNKNOWN
                            || status == TRUST_E_PROVIDER_UNKNOWN;
    }

    // A file that could not be read is checked again at the next scan.
    if (result.status == VerifyStatus::Unknown)
    {
        return result;
    }

    CachedSignature entry;
    entry.write_time = write_time;
    entry.size = size;
    entry.result = result;
    m_signatures.insert(path, entry);
    result.detail = signatureText(result);

    return result;
}
