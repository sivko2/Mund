// ProcessSecurity - account, integrity level, elevation and verification of
// live processes. Used only from the scanner thread.
//
// Everything is checked offline: account names are resolved only for local
// accounts (never through a domain controller) and signatures are verified
// against the local certificate store without revocation downloads.

#pragma once

#include "processinfo.h"

#include <QByteArray>
#include <QHash>
#include <QString>

bool enableDebugPrivilege();
bool isCurrentProcessElevated();

// Reads the security details of processes and verifies them. Signature and
// account name results are cached, so each executable is checked only once
// (again only after the file changed).
class ProcessSecurity
{
public:
    ProcessSecurity();

    void beginScan();
    void inspect(ProcessInfo &info, void *process_handle_ptr, bool kernel_process,
                 const QString &company);

private:
    // Result of verifying the signature of one executable file.
    struct SignatureResult
    {
        // Result of the signature check
        VerifyStatus status = VerifyStatus::Unknown;

        // Name of the signer (empty when not validly signed)
        QString signer;

        // True when the signature comes from a security catalog
        bool catalog = false;

        // Explanation of the result (not cached, it depends on the language)
        QString detail;

        // True when the file has no signature at all (not even in a catalog)
        bool not_signed = false;

        // Trust error (HRESULT) of a failed check, 0 otherwise
        quint32 trust_error = 0;

        // True when the executable file no longer exists
        bool file_missing = false;
    };

    // Signature result cached for an executable path.
    struct CachedSignature
    {
        // Last write time of the file when it was checked
        quint64 write_time = 0;

        // File size when it was checked
        quint64 size = 0;

        // Result of the check
        SignatureResult result;
    };

    void readToken(ProcessInfo &info, void *process_handle_ptr);
    QString accountName(void *sid_ptr, const QString &sid_text);
    bool isLocalSid(void *sid_ptr) const;
    SignatureResult verifyFile(const QString &path);
    static QString signatureText(const SignatureResult &result);

    // User SIDs reported by the terminal services API for the current scan,
    // keyed by process identifier
    QHash<quint32, QString> m_wts_sids;

    // Resolved account names keyed by SID text (empty when not resolvable)
    QHash<QString, QString> m_account_names;

    // Signature results keyed by executable path
    QHash<QString, CachedSignature> m_signatures;

    // SID of the local account domain of this computer (binary)
    QByteArray m_machine_sid;

    // SID of the user running Mund
    QString m_own_sid;

    // Account name of the session Mund runs in ("DOMAIN\user")
    QString m_own_name;

    // Full path of the Windows kernel image (verified for kernel processes)
    QString m_kernel_path;
};
