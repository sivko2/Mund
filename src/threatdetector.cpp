#include "threatdetector.h"

#include "translation.h"

#include <windows.h>

#include <QCoreApplication>

#include <algorithm>
#include <utility>
#include <vector>


namespace
{

// SID of the LocalSystem account
constexpr char SYSTEM_SID[] = "S-1-5-18";

// Prefix of SIDs of personal (local, domain or Entra ID) user accounts
constexpr char PERSONAL_SID_PREFIX[] = "S-1-5-21-";

// Text that marks a Microsoft company name or signer
constexpr char MICROSOFT_MARK[] = "Microsoft";

// Authors of Windows applications and services
constexpr const char *WINDOWS_AUTHORS[] = {"Microsoft", "Microsoft Corporation"};

// Shortest executable base name compared by edit distance (shorter names
// such as "smss" or "dwm" would match too many unrelated programs)
constexpr int MIN_LOOK_ALIKE_LENGTH = 5;

// Most catalog results kept before the cache is cleared
constexpr int MAX_CATALOG_CACHE = 4096;

// Windows process with fixed rules that malware imitates.
struct WindowsProcessRule
{
    // Executable name in lower case
    const char *exe_name_ptr;

    // True when the process always runs as LocalSystem
    bool must_be_system;

    // True when Windows runs only one instance of it
    bool single_instance;

    // Executable name of the parent process in lower case, or nullptr when
    // the parent is not fixed (or exits right after starting it)
    const char *parent_ptr;
};

// Critical Windows processes with fixed account, instance and parent rules
constexpr WindowsProcessRule CRITICAL_PROCESSES[] = {
    {"svchost.exe", false, false, "services.exe"},
    {"lsass.exe", true, true, "wininit.exe"},
    {"lsaiso.exe", true, true, "wininit.exe"},
    {"services.exe", true, true, "wininit.exe"},
    {"wininit.exe", true, true, nullptr},
    {"csrss.exe", true, false, nullptr},
    {"smss.exe", true, false, nullptr},
    {"winlogon.exe", true, false, nullptr},
};

// Windows executables that exist only in System32 or SysWOW64 (any
// subfolder) and are signed by Microsoft; explorer.exe lives in the Windows
// folder itself
constexpr const char *SYSTEM_EXECUTABLES[] = {
    "svchost.exe",    "lsass.exe",      "lsaiso.exe",     "services.exe",   "wininit.exe",
    "csrss.exe",      "smss.exe",       "winlogon.exe",   "taskhostw.exe",  "sihost.exe",
    "dwm.exe",        "spoolsv.exe",    "runtimebroker.exe", "conhost.exe", "dllhost.exe",
    "ctfmon.exe",     "fontdrvhost.exe", "searchindexer.exe", "wuauclt.exe", "rundll32.exe",
    "taskmgr.exe",    "userinit.exe",   "audiodg.exe",    "wmiprvse.exe",   "dashost.exe",
    "smartscreen.exe", "cmd.exe",       "powershell.exe", "regsvr32.exe",   "mshta.exe",
    "wscript.exe",    "cscript.exe",    "msiexec.exe",    "explorer.exe",
};

// Name of the Windows shell, the only system executable in the Windows folder
constexpr char EXPLORER_EXE[] = "explorer.exe";

// Folder fragments (lower case) of places every user can write to, where
// legitimate software is not installed
constexpr const char *USER_WRITABLE_MARKS[] = {
    "\\appdata\\local\\temp\\", "\\downloads\\",         "\\users\\public\\",
    "\\$recycle.bin\\",         "\\windows\\temp\\",     "\\windows\\tasks\\",
    "\\perflogs\\",             "\\system volume information\\",
};

// Document extensions (lower case) that fraudsters put before ".exe" to hide
// an executable, e.g. "invoice.pdf.exe"
constexpr const char *DECOY_EXTENSIONS[] = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".rtf",
    ".jpg", ".jpeg", ".png", ".gif", ".mp3", ".mp4", ".avi", ".zip", ".rar",
};

// Right-to-left override character (U+202E) used to reverse the visible end
// of a file name: "invoice" + U+202E + "gpj.exe" shows as "invoiceexe.jpg"
constexpr char16_t RIGHT_TO_LEFT_OVERRIDE = 0x202E;

// Well-known software vendor whose name fraudsters put into the version
// resource of their programs.
struct TrustedBrand
{
    // Word in the company name that claims the brand
    const char *claim_ptr;

    // Texts of which one appears in the signer of genuine programs,
    // separated by '|'
    const char *signers_ptr;
};

// Brands checked against the signer (a program claiming one of them must be
// signed by it)
constexpr TrustedBrand TRUSTED_BRANDS[] = {
    {"Microsoft", "Microsoft"},
    {"Google", "Google"},
    {"Apple", "Apple"},
    {"Adobe", "Adobe"},
    {"Mozilla", "Mozilla"},
    {"Oracle", "Oracle"},
    {"Intel", "Intel"},
    {"NVIDIA", "NVIDIA"},
    {"AMD", "Advanced Micro Devices|AMD"},
    {"Cisco", "Cisco"},
    {"Zoom", "Zoom"},
    {"Dropbox", "Dropbox"},
    {"Valve", "Valve"},
    {"Amazon", "Amazon"},
    {"Facebook", "Facebook|Meta Platforms"},
    {"Meta Platforms", "Meta Platforms|Facebook"},
    {"Kaspersky", "Kaspersky"},
    {"ESET", "ESET"},
    {"Avast", "Avast|Gen Digital"},
    {"Norton", "Norton|Symantec|Gen Digital"},
    {"Bitdefender", "Bitdefender"},
};

/*
 * Builds a case-insensitive pattern that matches any of the given names as a
 * whole word. Words of a name may be joined by spaces, dots, dashes,
 * underscores or nothing ("Time Doctor" also matches "TimeDoctor"); digits
 * may follow ("Ardamax2").
 *
 * Parameters:
 * - names: Product names, e.g. {"Time Doctor", "TimeDoctor"}.
 *
 * Returns: Compiled pattern.
 */
QRegularExpression namePattern(const QStringList &names)
{
    static const QRegularExpression separators(QStringLiteral("[\\s._\\-]+"));
    QStringList alternatives;

    for (const QString &name : names)
    {
        QStringList words = name.split(separators, Qt::SkipEmptyParts);

        for (QString &word : words)
        {
            word = QRegularExpression::escape(word);
        }

        alternatives.append(words.join(QStringLiteral("[\\s._\\-]*")));
    }

    const QRegularExpression pattern(
        QStringLiteral("(?<![a-z])(?:%1)(?![a-z])").arg(alternatives.join(QLatin1Char('|'))),
        QRegularExpression::CaseInsensitiveOption | QRegularExpression::UseUnicodePropertiesOption);
    pattern.optimize();

    return pattern;
}

/*
 * Returns the file name of an executable in lower case without ".exe".
 *
 * Parameters:
 * - exe_name: Executable file name, e.g. "SvcHost.exe".
 *
 * Returns: Base name, e.g. "svchost".
 */
QString exeBaseName(const QString &exe_name)
{
    QString base = exe_name.toLower();

    if (base.endsWith(QStringLiteral(".exe")))
    {
        base.chop(4);
    }

    return base;
}

/*
 * Replaces digits and letter pairs that look like other letters, so that
 * "svch0st" and "expl0rer" compare equal to the real names.
 *
 * Parameters:
 * - text: Lower-case name.
 *
 * Returns: Name with look-alike characters replaced.
 */
QString normalizeLookAlikes(const QString &text)
{
    QString result = text;
    result.replace(QLatin1Char('0'), QLatin1Char('o'));
    result.replace(QLatin1Char('1'), QLatin1Char('l'));
    result.replace(QLatin1Char('3'), QLatin1Char('e'));
    result.replace(QLatin1Char('4'), QLatin1Char('a'));
    result.replace(QLatin1Char('5'), QLatin1Char('s'));
    result.replace(QLatin1Char('7'), QLatin1Char('t'));
    result.replace(QStringLiteral("rn"), QStringLiteral("m"));
    result.replace(QStringLiteral("vv"), QStringLiteral("w"));

    return result;
}

/*
 * Calculates the edit distance of two strings, counting a swap of two
 * neighbouring characters as one edit ("scvhost" is one edit from
 * "svchost").
 *
 * Parameters:
 * - first: First string.
 * - second: Second string.
 *
 * Returns: Number of single-character insertions, deletions, substitutions
 * or neighbour swaps that turn one string into the other.
 */
int editDistance(const QString &first, const QString &second)
{
    const int first_length = static_cast<int>(first.size());
    const int second_length = static_cast<int>(second.size());
    std::vector<std::vector<int>> distance(first_length + 1, std::vector<int>(second_length + 1));

    for (int i = 0; i <= first_length; ++i)
    {
        distance[i][0] = i;
    }

    for (int j = 0; j <= second_length; ++j)
    {
        distance[0][j] = j;
    }

    for (int i = 1; i <= first_length; ++i)
    {
        for (int j = 1; j <= second_length; ++j)
        {
            const int cost = first.at(i - 1) == second.at(j - 1) ? 0 : 1;
            distance[i][j] = std::min({distance[i - 1][j] + 1, distance[i][j - 1] + 1,
                                       distance[i - 1][j - 1] + cost});

            if (i > 1 && j > 1 && first.at(i - 1) == second.at(j - 2)
                && first.at(i - 2) == second.at(j - 1))
            {
                distance[i][j] = std::min(distance[i][j], distance[i - 2][j - 2] + 1);
            }
        }
    }

    return distance[first_length][second_length];
}

/*
 * Returns the brand a company name claims.
 *
 * Parameters:
 * - author: Company name from the version resource.
 *
 * Returns: Pointer to the claimed brand, or nullptr when it claims none.
 */
const TrustedBrand *claimedBrand(const QString &author)
{
    // Patterns compiled once, in the order of TRUSTED_BRANDS.
    static const QList<QRegularExpression> claims = []()
    {
        QList<QRegularExpression> patterns;

        for (const TrustedBrand &brand : TRUSTED_BRANDS)
        {
            patterns.append(QRegularExpression(
                QStringLiteral("(?<![a-z])%1(?![a-z])")
                    .arg(QRegularExpression::escape(QString::fromLatin1(brand.claim_ptr))),
                QRegularExpression::CaseInsensitiveOption));
        }

        return patterns;
    }();

    if (author.isEmpty())
    {
        return nullptr;
    }

    for (int i = 0; i < claims.size(); ++i)
    {
        if (claims.at(i).match(author).hasMatch())
        {
            return &TRUSTED_BRANDS[i];
        }
    }

    return nullptr;
}

/*
 * Tells whether a signer belongs to a brand.
 *
 * Parameters:
 * - brand: Claimed brand.
 * - signer: Name of the verified signer.
 *
 * Returns: True when the signer is one of the brand's signers.
 */
bool isBrandSigner(const TrustedBrand &brand, const QString &signer)
{
    const QStringList signers = QString::fromLatin1(brand.signers_ptr).split(QLatin1Char('|'));

    for (const QString &name : signers)
    {
        if (signer.contains(name, Qt::CaseInsensitive))
        {
            return true;
        }
    }

    return false;
}

/*
 * Tells whether a trust error means the file has no signature at all.
 *
 * Parameters:
 * - trust_error: Trust error of the signature check.
 *
 * Returns: True when the executable is not signed.
 */
bool isNotSigned(quint32 trust_error)
{
    return trust_error == static_cast<quint32>(TRUST_E_NOSIGNATURE)
           || trust_error == static_cast<quint32>(TRUST_E_SUBJECT_FORM_UNKNOWN)
           || trust_error == static_cast<quint32>(TRUST_E_PROVIDER_UNKNOWN);
}

/*
 * Tells whether a trust error means the signature was tampered with or its
 * certificate was withdrawn.
 *
 * Parameters:
 * - trust_error: Trust error of the signature check.
 *
 * Returns: True for a changed file, a revoked or an explicitly distrusted
 * certificate.
 */
bool isBrokenSignature(quint32 trust_error)
{
    return trust_error == static_cast<quint32>(TRUST_E_BAD_DIGEST)
           || trust_error == static_cast<quint32>(CERT_E_REVOKED)
           || trust_error == static_cast<quint32>(TRUST_E_EXPLICIT_DISTRUST);
}

/*
 * Tells whether a trust error means the executable is signed with a
 * self-made or otherwise untrusted certificate.
 *
 * Parameters:
 * - trust_error: Trust error of the signature check.
 *
 * Returns: True for an untrusted root or test certificate.
 */
bool isUntrustedSignature(quint32 trust_error)
{
    return trust_error == static_cast<quint32>(CERT_E_UNTRUSTEDROOT)
           || trust_error == static_cast<quint32>(CERT_E_UNTRUSTEDTESTROOT);
}

/*
 * Returns a folder path in lower case with a trailing backslash.
 *
 * Parameters:
 * - path: Folder path (may be empty).
 *
 * Returns: Normalized path, or an empty string.
 */
QString folderPrefix(const QString &path)
{
    if (path.isEmpty())
    {
        return QString();
    }

    QString prefix = path.toLower();
    prefix.replace(QLatin1Char('/'), QLatin1Char('\\'));

    if (!prefix.endsWith(QLatin1Char('\\')))
    {
        prefix.append(QLatin1Char('\\'));
    }

    return prefix;
}

}  // namespace

/*
 * Creates the detector with the product lists of CLAUDE.md and the folders
 * of this computer.
 */
ThreatDetector::ThreatDetector()
    : m_own_pid(static_cast<quint32>(GetCurrentProcessId()))
{
    // Translated when a finding is made (see catalogFindings())
    const char *stalkerware_ptr = QT_TRANSLATE_NOOP("ThreatDetector", "Stalkerware");
    const char *criminal_ptr = QT_TRANSLATE_NOOP("ThreatDetector", "Criminal tooling");
    const char *monitoring_ptr = QT_TRANSLATE_NOOP("ThreatDetector", "Employee monitoring / insider threat");
    const char *parental_ptr = QT_TRANSLATE_NOOP("ThreatDetector", "School / parental control");

    // Stalkerware (RED)
    addSignature(ThreatLevel::Malicious, stalkerware_ptr, {QStringLiteral("Refog")});
    addSignature(ThreatLevel::Malicious, stalkerware_ptr, {QStringLiteral("Elite Keylogger")});
    addSignature(ThreatLevel::Malicious, stalkerware_ptr, {QStringLiteral("Actual Keylogger")});
    addSignature(ThreatLevel::Malicious, stalkerware_ptr, {QStringLiteral("Ardamax")});
    addSignature(ThreatLevel::Malicious, stalkerware_ptr, {QStringLiteral("Revealer Keylogger"),
                                                           QStringLiteral("Revealer")});
    addSignature(ThreatLevel::Malicious, stalkerware_ptr, {QStringLiteral("Perfect Keylogger")});
    addSignature(ThreatLevel::Malicious, stalkerware_ptr, {QStringLiteral("All In One Keylogger")});
    addSignature(ThreatLevel::Malicious, stalkerware_ptr, {QStringLiteral("Spyrix")});
    addSignature(ThreatLevel::Malicious, stalkerware_ptr, {QStringLiteral("Spytector")});
    addSignature(ThreatLevel::Malicious, stalkerware_ptr, {QStringLiteral("Realtime Spy")});
    addSignature(ThreatLevel::Malicious, stalkerware_ptr, {QStringLiteral("SniperSpy")});
    addSignature(ThreatLevel::Malicious, stalkerware_ptr, {QStringLiteral("WebWatcher")});
    addSignature(ThreatLevel::Malicious, stalkerware_ptr, {QStringLiteral("Spytech"), QStringLiteral("SpyAgent")});
    addSignature(ThreatLevel::Malicious, stalkerware_ptr, {QStringLiteral("NetVizor")});
    addSignature(ThreatLevel::Malicious, stalkerware_ptr, {QStringLiteral("Wolfeye")});
    addSignature(ThreatLevel::Malicious, stalkerware_ptr, {QStringLiteral("iKeyMonitor")});
    addSignature(ThreatLevel::Malicious, stalkerware_ptr, {QStringLiteral("Hoverwatch")});
    addSignature(ThreatLevel::Malicious, stalkerware_ptr, {QStringLiteral("KidLogger")});
    addSignature(ThreatLevel::Malicious, stalkerware_ptr, {QStringLiteral("FlexiSPY")});
    addSignature(ThreatLevel::Malicious, stalkerware_ptr, {QStringLiteral("mSpy")});
    addSignature(ThreatLevel::Malicious, stalkerware_ptr, {QStringLiteral("uMobix")});
    addSignature(ThreatLevel::Malicious, stalkerware_ptr, {QStringLiteral("Cocospy")});
    addSignature(ThreatLevel::Malicious, stalkerware_ptr, {QStringLiteral("Spyic")});
    addSignature(ThreatLevel::Malicious, stalkerware_ptr, {QStringLiteral("Spyzie")});
    addSignature(ThreatLevel::Malicious, stalkerware_ptr, {QStringLiteral("Eyezy")});
    addSignature(ThreatLevel::Malicious, stalkerware_ptr, {QStringLiteral("KidsGuard Pro"),
                                                           QStringLiteral("KidsGuard"),
                                                           QStringLiteral("ClevGuard")});
    addSignature(ThreatLevel::Malicious, stalkerware_ptr, {QStringLiteral("TheTruthSpy")});
    addSignature(ThreatLevel::Malicious, stalkerware_ptr, {QStringLiteral("XNSPY")});
    addSignature(ThreatLevel::Malicious, stalkerware_ptr, {QStringLiteral("Cerberus Anti Theft"),
                                                           QStringLiteral("Cerberus Phone Security"),
                                                           QStringLiteral("LSDroid")});
    addSignature(ThreatLevel::Malicious, stalkerware_ptr, {QStringLiteral("Copy9")});
    addSignature(ThreatLevel::Malicious, stalkerware_ptr, {QStringLiteral("Highster Mobile")});
    addSignature(ThreatLevel::Malicious, stalkerware_ptr, {QStringLiteral("Auto Forward Spy")});
    addSignature(ThreatLevel::Malicious, stalkerware_ptr, {QStringLiteral("BlackBox Security Monitor")});
    addSignature(ThreatLevel::Malicious, stalkerware_ptr, {QStringLiteral("Activity Monitor (Deep Software)"), QStringLiteral("Deep Software")});
    addSignature(ThreatLevel::Malicious, stalkerware_ptr, {QStringLiteral("Best Free Keylogger")});
    addSignature(ThreatLevel::Malicious, stalkerware_ptr, {QStringLiteral("HomeGuard Activity Monitor"), QStringLiteral("HomeGuard")});
    addSignature(ThreatLevel::Malicious, stalkerware_ptr, {QStringLiteral("StealthGenie")});
    addSignature(ThreatLevel::Malicious, stalkerware_ptr, {QStringLiteral("MobiStealth")});
    addSignature(ThreatLevel::Malicious, stalkerware_ptr, {QStringLiteral("LetMeSpy")});
    addSignature(ThreatLevel::Malicious, stalkerware_ptr, {QStringLiteral("pcTattletale")});

    // Fraudster and criminal tooling (RED); NetSupport RAT is a misused
    // NetSupport Manager client, recognized in checkRemoteTools()
    addSignature(ThreatLevel::Malicious, criminal_ptr, {QStringLiteral("Remcos")});
    addSignature(ThreatLevel::Malicious, criminal_ptr, {QStringLiteral("AsyncRAT")});
    addSignature(ThreatLevel::Malicious, criminal_ptr, {QStringLiteral("DcRAT")});
    addSignature(ThreatLevel::Malicious, criminal_ptr, {QStringLiteral("Quasar RAT"),
                                                        QStringLiteral("Quasar Client")});
    addSignature(ThreatLevel::Malicious, criminal_ptr, {QStringLiteral("njRAT")});
    addSignature(ThreatLevel::Malicious, criminal_ptr, {QStringLiteral("NanoCore")});
    addSignature(ThreatLevel::Malicious, criminal_ptr, {QStringLiteral("DarkComet")});
    addSignature(ThreatLevel::Malicious, criminal_ptr, {QStringLiteral("XWorm")});
    addSignature(ThreatLevel::Malicious, criminal_ptr, {QStringLiteral("Warzone RAT")});
    addSignature(ThreatLevel::Malicious, criminal_ptr, {QStringLiteral("Ave Maria")});
    addSignature(ThreatLevel::Malicious, criminal_ptr, {QStringLiteral("NetWire")});
    addSignature(ThreatLevel::Malicious, criminal_ptr, {QStringLiteral("Dridex")});
    addSignature(ThreatLevel::Malicious, criminal_ptr, {QStringLiteral("QakBot"), QStringLiteral("QBot")});
    addSignature(ThreatLevel::Malicious, criminal_ptr, {QStringLiteral("IcedID")});
    addSignature(ThreatLevel::Malicious, criminal_ptr, {QStringLiteral("TrickBot")});
    addSignature(ThreatLevel::Malicious, criminal_ptr, {QStringLiteral("Ursnif"), QStringLiteral("Gozi")});
    addSignature(ThreatLevel::Malicious, criminal_ptr, {QStringLiteral("Emotet")});
    addSignature(ThreatLevel::Malicious, criminal_ptr, {QStringLiteral("Agent Tesla")});
    addSignature(ThreatLevel::Malicious, criminal_ptr, {QStringLiteral("FormBook")});

    // Generic words (Vidar, Aurora, Orcus, Vinci, Bumblebee, ZeuS) are only
    // matched together with a malware word, so user names, folders and
    // legitimate products of the same name are not flagged
    addSignature(ThreatLevel::Malicious, criminal_ptr, {QStringLiteral("Vidar Stealer")});
    addSignature(ThreatLevel::Malicious, criminal_ptr, {QStringLiteral("Raccoon Stealer")});
    addSignature(ThreatLevel::Malicious, criminal_ptr, {QStringLiteral("Stealc")});
    addSignature(ThreatLevel::Malicious, criminal_ptr, {QStringLiteral("RisePro")});
    addSignature(ThreatLevel::Malicious, criminal_ptr, {QStringLiteral("PureLogs"),
                                                        QStringLiteral("PureLogs Stealer")});
    addSignature(ThreatLevel::Malicious, criminal_ptr, {QStringLiteral("Snake Keylogger"),
                                                        QStringLiteral("404 Keylogger")});
    addSignature(ThreatLevel::Malicious, criminal_ptr, {QStringLiteral("Lokibot")});
    addSignature(ThreatLevel::Malicious, criminal_ptr, {QStringLiteral("Aurora Stealer")});
    addSignature(ThreatLevel::Malicious, criminal_ptr, {QStringLiteral("Stealer")});
    addSignature(ThreatLevel::Malicious, criminal_ptr, {QStringLiteral("VenomRAT")});
    addSignature(ThreatLevel::Malicious, criminal_ptr, {QStringLiteral("DarkGate")});
    addSignature(ThreatLevel::Malicious, criminal_ptr, {QStringLiteral("Orcus RAT")});
    addSignature(ThreatLevel::Malicious, criminal_ptr, {QStringLiteral("Gh0st RAT"),
                                                        QStringLiteral("Gh0st")});
    addSignature(ThreatLevel::Malicious, criminal_ptr, {QStringLiteral("BitRAT")});
    addSignature(ThreatLevel::Malicious, criminal_ptr, {QStringLiteral("LokiRAT")});
    addSignature(ThreatLevel::Malicious, criminal_ptr, {QStringLiteral("LimeRAT")});
    addSignature(ThreatLevel::Malicious, criminal_ptr, {QStringLiteral("Vinci RAT")});
    addSignature(ThreatLevel::Malicious, criminal_ptr, {QStringLiteral("SocGholish"),
                                                        QStringLiteral("FakeUpdates")});
    addSignature(ThreatLevel::Malicious, criminal_ptr, {QStringLiteral("Gootloader")});
    addSignature(ThreatLevel::Malicious, criminal_ptr, {QStringLiteral("Latrodectus")});
    addSignature(ThreatLevel::Malicious, criminal_ptr, {QStringLiteral("Pikabot")});
    addSignature(ThreatLevel::Malicious, criminal_ptr, {QStringLiteral("Bumblebee Loader")});
    addSignature(ThreatLevel::Malicious, criminal_ptr, {QStringLiteral("BuLoader")});
    addSignature(ThreatLevel::Malicious, criminal_ptr, {QStringLiteral("CloudEyE"),
                                                        QStringLiteral("GuLoader")});
    addSignature(ThreatLevel::Malicious, criminal_ptr, {QStringLiteral("ZeuS Trojan"),
                                                        QStringLiteral("Zeus Panda"),
                                                        QStringLiteral("Zbot")});
    addSignature(ThreatLevel::Malicious, criminal_ptr, {QStringLiteral("ZLoader")});
    addSignature(ThreatLevel::Malicious, criminal_ptr, {QStringLiteral("Lumma"), QStringLiteral("LummaC2")});
    addSignature(ThreatLevel::Malicious, criminal_ptr, {QStringLiteral("RedLine Stealer")});

    // Employee monitoring and insider threat (RED)
    addSignature(ThreatLevel::Malicious, monitoring_ptr, {QStringLiteral("Teramind")});
    addSignature(ThreatLevel::Malicious, monitoring_ptr, {QStringLiteral("ActivTrak")});
    addSignature(ThreatLevel::Malicious, monitoring_ptr, {QStringLiteral("Veriato"),
                                                           QStringLiteral("Spector 360")});
    addSignature(ThreatLevel::Malicious, monitoring_ptr, {QStringLiteral("InterGuard")});
    addSignature(ThreatLevel::Malicious, monitoring_ptr, {QStringLiteral("StaffCop")});
    addSignature(ThreatLevel::Malicious, monitoring_ptr, {QStringLiteral("Controlio")});
    addSignature(ThreatLevel::Malicious, monitoring_ptr, {QStringLiteral("Kickidler")});
    addSignature(ThreatLevel::Malicious, monitoring_ptr, {QStringLiteral("CurrentWare")});
    addSignature(ThreatLevel::Malicious, monitoring_ptr, {QStringLiteral("Hubstaff")});
    addSignature(ThreatLevel::Malicious, monitoring_ptr, {QStringLiteral("Time Doctor")});
    addSignature(ThreatLevel::Malicious, monitoring_ptr, {QStringLiteral("DeskTime")});
    addSignature(ThreatLevel::Malicious, monitoring_ptr, {QStringLiteral("Insightful"),
                                                           QStringLiteral("Workpuls")});
    addSignature(ThreatLevel::Malicious, monitoring_ptr, {QStringLiteral("WorkTime")});
    addSignature(ThreatLevel::Malicious, monitoring_ptr, {QStringLiteral("Work Examiner")});
    addSignature(ThreatLevel::Malicious, monitoring_ptr, {QStringLiteral("Monitask")});
    addSignature(ThreatLevel::Malicious, monitoring_ptr, {QStringLiteral("Mipko")});
    addSignature(ThreatLevel::Malicious, monitoring_ptr, {QStringLiteral("Proofpoint ITM"),
                                                           QStringLiteral("ObserveIT")});
    addSignature(ThreatLevel::Malicious, monitoring_ptr, {QStringLiteral("DTEX Systems"),
                                                           QStringLiteral("DTEX InTERCEPT"),
                                                           QStringLiteral("DTEX")});
    addSignature(ThreatLevel::Malicious, monitoring_ptr, {QStringLiteral("Mimecast Incydr"),
                                                           QStringLiteral("Incydr")});
    addSignature(ThreatLevel::Malicious, monitoring_ptr, {QStringLiteral("Code42")});
    addSignature(ThreatLevel::Malicious, monitoring_ptr, {QStringLiteral("Insider Risk Management"),
                                                           QStringLiteral("Purview Insider Risk")});
    addSignature(ThreatLevel::Malicious, monitoring_ptr, {QStringLiteral("Syteca")});
    addSignature(ThreatLevel::Malicious, monitoring_ptr, {QStringLiteral("Ekran System"),
                                                           QStringLiteral("Ekran")});
    addSignature(ThreatLevel::Malicious, monitoring_ptr, {QStringLiteral("Cyberhaven")});
    addSignature(ThreatLevel::Malicious, monitoring_ptr, {QStringLiteral("Forcepoint")});
    addSignature(ThreatLevel::Malicious, monitoring_ptr, {QStringLiteral("Safetica")});
    addSignature(ThreatLevel::Malicious, monitoring_ptr, {QStringLiteral("CleverControl")});
    addSignature(ThreatLevel::Malicious, monitoring_ptr, {QStringLiteral("SentryPC")});
    addSignature(ThreatLevel::Malicious, monitoring_ptr, {QStringLiteral("SoftActivity")});
    addSignature(ThreatLevel::Malicious, monitoring_ptr, {QStringLiteral("Spyrix Employee Monitoring")});
    addSignature(ThreatLevel::Malicious, monitoring_ptr, {QStringLiteral("OsMonitor")});
    addSignature(ThreatLevel::Malicious, monitoring_ptr, {QStringLiteral("LanAgent"),
                                                           QStringLiteral("BrowseControl")});
    addSignature(ThreatLevel::Malicious, monitoring_ptr, {QStringLiteral("BrowseReporter")});
    addSignature(ThreatLevel::Malicious, monitoring_ptr, {QStringLiteral("Prodoscore")});
    addSignature(ThreatLevel::Malicious, monitoring_ptr, {QStringLiteral("Sapience Analytics"),
                                                           QStringLiteral("Sapience")});
    addSignature(ThreatLevel::Malicious, monitoring_ptr, {QStringLiteral("Clockify")});
    addSignature(ThreatLevel::Malicious, monitoring_ptr, {QStringLiteral("Toggl Track"),
                                                           QStringLiteral("Toggl")});
    addSignature(ThreatLevel::Malicious, monitoring_ptr, {QStringLiteral("Harvest Time Tracker"),
                                                           QStringLiteral("Harvest for Windows"),
                                                           QStringLiteral("Iridesco")});
    addSignature(ThreatLevel::Malicious, monitoring_ptr, {QStringLiteral("Traqq")});
    addSignature(ThreatLevel::Malicious, monitoring_ptr, {QStringLiteral("KeepActive")});
    addSignature(ThreatLevel::Malicious, monitoring_ptr, {QStringLiteral("Exabeam")});
    addSignature(ThreatLevel::Malicious, monitoring_ptr, {QStringLiteral("Securonix")});
    addSignature(ThreatLevel::Malicious, monitoring_ptr, {QStringLiteral("Splunk UBA"),
                                                           QStringLiteral("Splunk User Behavior Analytics")});
    addSignature(ThreatLevel::Malicious, monitoring_ptr, {QStringLiteral("Varonis")});
    addSignature(ThreatLevel::Malicious, monitoring_ptr, {QStringLiteral("SpyCloud")});

    // School and parental control (RED)
    addSignature(ThreatLevel::Malicious, parental_ptr, {QStringLiteral("GoGuardian")});
    addSignature(ThreatLevel::Malicious, parental_ptr, {QStringLiteral("Securly")});
    addSignature(ThreatLevel::Malicious, parental_ptr, {QStringLiteral("Lightspeed Systems"),
                                                       QStringLiteral("Lightspeed Filter"),
                                                       QStringLiteral("Lightspeed Classroom"),
                                                       QStringLiteral("Lightspeed Alert")});
    addSignature(ThreatLevel::Malicious, parental_ptr, {QStringLiteral("NetSupport School")});
    addSignature(ThreatLevel::Malicious, parental_ptr, {QStringLiteral("LanSchool")});
    addSignature(ThreatLevel::Malicious, parental_ptr, {QStringLiteral("Impero")});
    addSignature(ThreatLevel::Malicious, parental_ptr, {QStringLiteral("Qustodio")});
    addSignature(ThreatLevel::Malicious, parental_ptr, {QStringLiteral("Net Nanny")});
    addSignature(ThreatLevel::Malicious, parental_ptr, {QStringLiteral("Kaspersky Safe Kids")});
    addSignature(ThreatLevel::Malicious, parental_ptr, {QStringLiteral("Norton Family")});
    addSignature(ThreatLevel::Malicious, parental_ptr, {QStringLiteral("Senso.cloud"),
                                                       QStringLiteral("Senso Cloud")});
    addSignature(ThreatLevel::Malicious, parental_ptr, {QStringLiteral("Dyknow")});
    addSignature(ThreatLevel::Malicious, parental_ptr, {QStringLiteral("Hapara"), QStringLiteral("Hāpara")});
    addSignature(ThreatLevel::Malicious, parental_ptr, {QStringLiteral("Blocksi")});
    addSignature(ThreatLevel::Malicious, parental_ptr, {QStringLiteral("AristotleK12"),
                                                       QStringLiteral("Aristotle K12")});
    addSignature(ThreatLevel::Malicious, parental_ptr, {QStringLiteral("Netop Vision")});
    addSignature(ThreatLevel::Malicious, parental_ptr, {QStringLiteral("Gaggle")});
    addSignature(ThreatLevel::Malicious, parental_ptr, {QStringLiteral("Bark for Schools"),
                                                       QStringLiteral("Bark Technologies"),
                                                       QStringLiteral("Bark Parental")});
    addSignature(ThreatLevel::Malicious, parental_ptr, {QStringLiteral("Linewize")});
    addSignature(ThreatLevel::Malicious, parental_ptr, {QStringLiteral("Veyon")});
    addSignature(ThreatLevel::Malicious, parental_ptr, {QStringLiteral("Apple Classroom")});
    addSignature(ThreatLevel::Malicious, parental_ptr, {QStringLiteral("Apple School Manager")});
    addSignature(ThreatLevel::Malicious, parental_ptr, {QStringLiteral("Aura Parental")});
    addSignature(ThreatLevel::Malicious, parental_ptr, {QStringLiteral("Circle Parental"),
                                                       QStringLiteral("Circle Home Plus"),
                                                       QStringLiteral("Circle Media Labs")});
    addSignature(ThreatLevel::Malicious, parental_ptr, {QStringLiteral("mSpy")});
    addSignature(ThreatLevel::Malicious, parental_ptr, {QStringLiteral("Eyezy")});
    addSignature(ThreatLevel::Malicious, parental_ptr, {QStringLiteral("Kidslox")});
    addSignature(ThreatLevel::Malicious, parental_ptr, {QStringLiteral("OurPact")});
    addSignature(ThreatLevel::Malicious, parental_ptr, {QStringLiteral("FamiSafe")});
    addSignature(ThreatLevel::Malicious, parental_ptr, {QStringLiteral("Apple Screen Time")});
    addSignature(ThreatLevel::Malicious, parental_ptr, {QStringLiteral("Mobicip")});
    addSignature(ThreatLevel::Malicious, parental_ptr, {QStringLiteral("Google Family Link"),
                                                       QStringLiteral("Family Link")});

    // Remote access tools that fraudsters impersonate
    addRemoteTool(QStringLiteral("AnyDesk"), {QStringLiteral("AnyDesk")},
                  {QStringLiteral("AnyDesk"), QStringLiteral("philandro")}, {QStringLiteral("anydesk")});
    addRemoteTool(QStringLiteral("TeamViewer"), {QStringLiteral("TeamViewer")},
                  {QStringLiteral("TeamViewer")}, {QStringLiteral("teamviewer"), QStringLiteral("teamviewer_service")});
    addRemoteTool(QStringLiteral("UltraViewer"), {QStringLiteral("UltraViewer")},
                  {QStringLiteral("UltraViewer"), QStringLiteral("DucFabulous"), QStringLiteral("Duc Fabulous")},
                  {QStringLiteral("ultraviewer")});
    addRemoteTool(QStringLiteral("Ammyy Admin"), {QStringLiteral("Ammyy")},
                  {QStringLiteral("Ammyy")}, {QStringLiteral("ammyy")});
    addRemoteTool(QStringLiteral("ScreenConnect (ConnectWise Control)"),
                  {QStringLiteral("ScreenConnect"), QStringLiteral("ConnectWise Control")},
                  {QStringLiteral("ConnectWise"), QStringLiteral("ScreenConnect")},
                  {QStringLiteral("screenconnect")});
    addRemoteTool(QStringLiteral("Splashtop"), {QStringLiteral("Splashtop")},
                  {QStringLiteral("Splashtop")}, {QStringLiteral("splashtop")});
    addRemoteTool(QStringLiteral("Supremo"), {QStringLiteral("Supremo")},
                  {QStringLiteral("Nanosystems"), QStringLiteral("Supremo")}, {QStringLiteral("supremo")});
    addRemoteTool(QStringLiteral("RustDesk"), {QStringLiteral("RustDesk")},
                  {QStringLiteral("RustDesk"), QStringLiteral("Purslane")}, {QStringLiteral("rustdesk")});
    addRemoteTool(QStringLiteral("LogMeIn"), {QStringLiteral("LogMeIn")},
                  {QStringLiteral("LogMeIn"), QStringLiteral("GoTo")}, {QStringLiteral("logmein")});
    addRemoteTool(QStringLiteral("Atera"), {QStringLiteral("Atera"), QStringLiteral("AteraAgent")},
                  {QStringLiteral("Atera")}, {QStringLiteral("ateraagent")});
    addRemoteTool(QStringLiteral("MeshAgent (MeshCentral)"),
                  {QStringLiteral("MeshAgent"), QStringLiteral("Mesh Agent"), QStringLiteral("MeshCentral")},
                  {QStringLiteral("Mesh")}, {QStringLiteral("meshagent")});
    addRemoteTool(QStringLiteral("NetSupport Manager"), {QStringLiteral("NetSupport")},
                  {QStringLiteral("NetSupport")}, {QStringLiteral("client32")});
    addRemoteTool(QStringLiteral("Remote Utilities"),
                  {QStringLiteral("Remote Utilities"), QStringLiteral("rutserv"), QStringLiteral("rfusclient")},
                  {QStringLiteral("Remote Utilities"), QStringLiteral("Usoris")},
                  {QStringLiteral("rutserv"), QStringLiteral("rfusclient")});

    // Folders of this computer
    wchar_t windows_dir[MAX_PATH];
    const UINT length = GetWindowsDirectoryW(windows_dir, MAX_PATH);

    if (length > 0 && length < MAX_PATH)
    {
        m_windows_dir = folderPrefix(QString::fromWCharArray(windows_dir, static_cast<int>(length)));
        m_system_dirs.append(m_windows_dir + QStringLiteral("system32\\"));
        m_system_dirs.append(m_windows_dir + QStringLiteral("syswow64\\"));
    }

    const char *program_variables[] = {"ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"};

    for (const char *variable_ptr : program_variables)
    {
        const QString folder = folderPrefix(qEnvironmentVariable(variable_ptr));

        if (!folder.isEmpty() && !m_program_dirs.contains(folder))
        {
            m_program_dirs.append(folder);
        }
    }

    m_program_data_dir = folderPrefix(qEnvironmentVariable("ProgramData"));
}

/*
 * Checks all processes of one scan and fills their threat level and
 * findings.
 *
 * Parameters:
 * - processes: Processes of the scan (all other fields already filled).
 */
void ThreatDetector::analyze(ProcessInfoList &processes)
{
    QHash<quint32, const ProcessInfo *> by_pid;
    QHash<QString, int> instance_counts;
    by_pid.reserve(processes.size());

    for (const ProcessInfo &info : std::as_const(processes))
    {
        by_pid.insert(info.pid, &info);
        instance_counts[info.exeName.toLower()] += 1;
    }

    if (m_catalog_cache.size() > MAX_CATALOG_CACHE)
    {
        m_catalog_cache.clear();
    }

    // Findings are collected first, so the checks always read unchanged data.
    std::vector<FindingList> results(processes.size());

    for (int i = 0; i < processes.size(); ++i)
    {
        const ProcessInfo &info = processes.at(i);

        if (info.pid == 0 || info.pid == m_own_pid)
        {
            continue;
        }

        FindingList &findings = results[i];
        findings.append(catalogFindings(info));
        checkRemoteTools(info, findings);
        checkWindowsImpersonation(info, by_pid, instance_counts, findings);
        checkLookAlikeName(info, findings);
        checkAuthorAndUser(info, findings);
    }

    for (int i = 0; i < processes.size(); ++i)
    {
        ProcessInfo &info = processes[i];
        info.threatLevel = ThreatLevel::None;
        info.threatFindings.clear();

        // Most severe findings first.
        FindingList &findings = results[i];
        std::stable_sort(findings.begin(), findings.end(), [](const Finding &left, const Finding &right)
        {
            return static_cast<int>(left.level) > static_cast<int>(right.level);
        });

        for (const Finding &finding : std::as_const(findings))
        {
            if (static_cast<int>(finding.level) > static_cast<int>(info.threatLevel))
            {
                info.threatLevel = finding.level;
            }

            if (!info.threatFindings.contains(finding.text))
            {
                info.threatFindings.append(finding.text);
            }
        }

        // A flagged process (trust SUSPICIOUS or CRITICAL) is never a Windows
        // application or service.
        info.windowsProcess = info.threatLevel == ThreatLevel::None && isWindowsProcess(info);
    }
}

/*
 * Adds a product of the stalkerware, criminal, monitoring or parental list.
 *
 * Parameters:
 * - level: Threat level of the list.
 * - category_ptr: Name of the list in English (translated in the findings).
 * - names: Product name first, then other names it is known by.
 */
void ThreatDetector::addSignature(ThreatLevel level, const char *category_ptr, const QStringList &names)
{
    Signature signature;
    signature.level = level;
    signature.category_ptr = category_ptr;
    signature.product = names.first();
    signature.pattern = namePattern(names);
    m_signatures.append(signature);
}

/*
 * Adds a remote access tool that is checked for impersonation.
 *
 * Parameters:
 * - product: Product name shown in findings.
 * - names: Names the tool is recognized by.
 * - vendors: Texts of which one appears in the signer of a genuine copy.
 * - exe_names: Executable base names (lower case) of the genuine tool.
 */
void ThreatDetector::addRemoteTool(const QString &product, const QStringList &names,
                                   const QStringList &vendors, const QStringList &exe_names)
{
    RemoteTool tool;
    tool.product = product;
    tool.pattern = namePattern(names);
    tool.vendors = vendors;
    tool.exe_names = exe_names;
    m_remote_tools.append(tool);
}

/*
 * Matches the service or application name, executable, author, signer and
 * path of a process against the product lists. Results are cached.
 *
 * Parameters:
 * - info: Process to check.
 *
 * Returns: One finding per matched product.
 */
const ThreatDetector::FindingList &ThreatDetector::catalogFindings(const ProcessInfo &info)
{
    const QString text = info.name + QLatin1Char('\n') + info.exeName + QLatin1Char('\n') + info.author
                         + QLatin1Char('\n') + info.signer + QLatin1Char('\n') + info.path;

    // The findings are cached as translated text, so per language
    const QString key = Translation::currentCode() + QLatin1Char('\n') + text;
    const auto cached = m_catalog_cache.constFind(key);

    if (cached != m_catalog_cache.constEnd())
    {
        return *cached;
    }

    FindingList findings;

    for (const Signature &signature : std::as_const(m_signatures))
    {
        if (signature.pattern.match(text).hasMatch())
        {
            Finding finding;
            finding.level = signature.level;
            finding.text = QStringLiteral("%1: %2")
                               .arg(QCoreApplication::translate("ThreatDetector", signature.category_ptr),
                                    signature.product);
            findings.append(finding);
        }
    }

    return *m_catalog_cache.insert(key, findings);
}

/*
 * Checks whether a process presents itself as a remote access tool and, if
 * so, whether it is the genuine tool signed by its vendor.
 *
 * Parameters:
 * - info: Process to check.
 * - findings: Receives the findings.
 */
void ThreatDetector::checkRemoteTools(const ProcessInfo &info, FindingList &findings) const
{
    const QString text = info.name + QLatin1Char('\n') + info.exeName + QLatin1Char('\n') + info.author;
    const QString lower_path = info.path.toLower();

    for (const RemoteTool &tool : m_remote_tools)
    {
        if (!tool.pattern.match(text).hasMatch())
        {
            continue;
        }

        bool genuine = false;

        if (info.verifyStatus == VerifyStatus::Ok)
        {
            for (const QString &vendor : tool.vendors)
            {
                if (info.signer.contains(vendor, Qt::CaseInsensitive))
                {
                    genuine = true;
                    break;
                }
            }
        }

        Finding finding;

        // NetSupport Manager installed by an administrator lives in Program
        // Files; the same client dropped anywhere else is the NetSupport RAT.
        if (tool.exe_names.contains(QStringLiteral("client32"))
            && (!genuine || (!lower_path.isEmpty() && !isTrustedLocation(lower_path))))
        {
            finding.level = ThreatLevel::Malicious;
            finding.text = genuine
                               ? QCoreApplication::translate("ThreatDetector",
                                           "Criminal tooling: NetSupport RAT (NetSupport client "
                                           "running outside Program Files)")
                               : QCoreApplication::translate("ThreatDetector",
                                           "Criminal tooling: NetSupport RAT (NetSupport client "
                                           "not signed by NetSupport)");
        }
        else if (genuine)
        {
            if (lower_path.isEmpty() || !isUserWritable(lower_path))
            {
                break;
            }

            finding.level = ThreatLevel::Suspicious;
            finding.text = QCoreApplication::translate("ThreatDetector",
                        "Genuine %1 started from a user-writable folder - portable "
                        "remote access tools are a favourite of support scammers")
                               .arg(tool.product);
        }
        else if (info.verifyStatus == VerifyStatus::Unknown)
        {
            finding.level = ThreatLevel::Suspicious;
            finding.text = QCoreApplication::translate("ThreatDetector",
                        "Looks like %1, but the executable cannot be verified")
                               .arg(tool.product);
        }
        else if (!info.signer.isEmpty())
        {
            finding.level = ThreatLevel::Malicious;
            finding.text = QCoreApplication::translate("ThreatDetector",
                        "Impersonation: claims to be %1 but is signed by \"%2\"")
                               .arg(tool.product, info.signer);
        }
        else
        {
            finding.level = ThreatLevel::Malicious;
            finding.text = QCoreApplication::translate("ThreatDetector",
                        "Impersonation: claims to be %1 but is not signed by its "
                        "vendor (%2)")
                               .arg(tool.product, info.verifyDetail);
        }

        findings.append(finding);
        break;
    }
}

/*
 * Checks processes that carry the name of a Windows system executable: they
 * must run from the system folders, be signed by Microsoft, and critical
 * ones must also have the right account, parent and number of instances.
 *
 * Parameters:
 * - info: Process to check.
 * - by_pid: All processes of the scan keyed by process identifier.
 * - instance_counts: Number of processes per executable name (lower case).
 * - findings: Receives the findings.
 */
void ThreatDetector::checkWindowsImpersonation(const ProcessInfo &info,
                                               const QHash<quint32, const ProcessInfo *> &by_pid,
                                               const QHash<QString, int> &instance_counts,
                                               FindingList &findings) const
{
    const QString exe_name = info.exeName.toLower();
    bool system_executable = false;

    for (const char *name_ptr : SYSTEM_EXECUTABLES)
    {
        if (exe_name == QLatin1String(name_ptr))
        {
            system_executable = true;
            break;
        }
    }

    if (!system_executable)
    {
        return;
    }

    const QString lower_path = info.path.toLower();

    if (!lower_path.isEmpty())
    {
        const bool explorer_location = exe_name == QLatin1String(EXPLORER_EXE)
                                       && lower_path == m_windows_dir + exe_name;

        if (!explorer_location && !isSystemLocation(lower_path))
        {
            Finding finding;
            finding.level = ThreatLevel::Malicious;
            finding.text = QCoreApplication::translate("ThreatDetector",
                        "Impersonation: Windows process name \"%1\" running from %2")
                               .arg(info.exeName, info.path);
            findings.append(finding);
        }
        else if (info.verifyStatus == VerifyStatus::Ok
                 && !info.signer.contains(QLatin1String(MICROSOFT_MARK), Qt::CaseInsensitive))
        {
            Finding finding;
            finding.level = ThreatLevel::Malicious;
            finding.text = QCoreApplication::translate("ThreatDetector",
                        "Impersonation: Windows file \"%1\" is signed by \"%2\" "
                        "instead of Microsoft")
                               .arg(info.exeName, info.signer);
            findings.append(finding);
        }
        else if (isNotSigned(info.trustError) || isBrokenSignature(info.trustError))
        {
            Finding finding;
            finding.level = ThreatLevel::Malicious;
            finding.text = QCoreApplication::translate("ThreatDetector",
                        "Impersonation: Windows file \"%1\" is not validly signed by "
                        "Microsoft (%2)")
                               .arg(info.exeName, info.verifyDetail);
            findings.append(finding);
        }
    }

    for (const WindowsProcessRule &rule : CRITICAL_PROCESSES)
    {
        if (exe_name != QLatin1String(rule.exe_name_ptr))
        {
            continue;
        }

        if (rule.must_be_system && !info.userSid.isEmpty()
            && info.userSid != QLatin1String(SYSTEM_SID))
        {
            Finding finding;
            finding.level = ThreatLevel::Malicious;
            finding.text = QCoreApplication::translate("ThreatDetector",
                        "Impersonation: %1 must run as SYSTEM, but runs as %2")
                               .arg(info.exeName, info.user.isEmpty() ? info.userSid : info.user);
            findings.append(finding);
        }

        const int count = instance_counts.value(exe_name);

        if (rule.single_instance && count > 1)
        {
            Finding finding;
            finding.level = ThreatLevel::Malicious;
            finding.text = QCoreApplication::translate("ThreatDetector",
                        "Impersonation: %1 instances of %2 are running, Windows runs "
                        "only one")
                               .arg(count)
                               .arg(info.exeName);
            findings.append(finding);
        }

        const ProcessInfo *parent_ptr = by_pid.value(info.parentPid, nullptr);

        if (rule.parent_ptr != nullptr && parent_ptr != nullptr
            && parent_ptr->exeName.toLower() != QLatin1String(rule.parent_ptr))
        {
            Finding finding;
            finding.level = ThreatLevel::Malicious;
            finding.text = QCoreApplication::translate("ThreatDetector",
                        "Impersonation: %1 was started by %2 (PID %3) instead of %4")
                               .arg(info.exeName, parent_ptr->exeName)
                               .arg(parent_ptr->pid)
                               .arg(QLatin1String(rule.parent_ptr));
            findings.append(finding);
        }

        break;
    }
}

/*
 * Checks executable names that imitate Windows system executables or remote
 * access tools ("svch0st.exe", "scvhost.exe", "anydeks.exe"), and names that
 * hide the ".exe" extension ("invoice.pdf.exe").
 *
 * Parameters:
 * - info: Process to check.
 * - findings: Receives the findings.
 */
void ThreatDetector::checkLookAlikeName(const ProcessInfo &info, FindingList &findings) const
{
    if (info.exeName.isEmpty())
    {
        return;
    }

    const QString lower_name = info.exeName.toLower();

    if (info.exeName.contains(QChar(RIGHT_TO_LEFT_OVERRIDE)))
    {
        Finding finding;
        finding.level = ThreatLevel::Malicious;
        finding.text = QCoreApplication::translate("ThreatDetector",
                    "Impersonation: file name uses a hidden right-to-left character "
                    "to disguise its extension");
        findings.append(finding);
    }

    for (const char *extension_ptr : DECOY_EXTENSIONS)
    {
        if (lower_name.endsWith(QString::fromLatin1(extension_ptr) + QStringLiteral(".exe")))
        {
            Finding finding;
            finding.level = ThreatLevel::Malicious;
            finding.text = QCoreApplication::translate("ThreatDetector",
                        "Impersonation: \"%1\" is a program disguised as a %2 file")
                               .arg(info.exeName, QString::fromLatin1(extension_ptr + 1).toUpper());
            findings.append(finding);
            break;
        }
    }

    // Targets: Windows system executables (signed by Microsoft) and remote
    // access tools (signed by their vendors).
    const QString base = exeBaseName(info.exeName);
    const QString normalized = normalizeLookAlikes(base);
    QList<std::pair<QString, QStringList>> targets;

    for (const char *name_ptr : SYSTEM_EXECUTABLES)
    {
        targets.append({exeBaseName(QLatin1String(name_ptr)), {QString::fromLatin1(MICROSOFT_MARK)}});
    }

    for (const RemoteTool &tool : m_remote_tools)
    {
        for (const QString &exe_name : tool.exe_names)
        {
            targets.append({exe_name, tool.vendors});
        }
    }

    for (const auto &target : std::as_const(targets))
    {
        if (base == target.first)
        {
            return;
        }
    }

    for (const auto &target : std::as_const(targets))
    {
        const bool look_alike = normalized == target.first
                                || (target.first.size() >= MIN_LOOK_ALIKE_LENGTH
                                    && editDistance(base, target.first) == 1);

        if (!look_alike)
        {
            continue;
        }

        // A file signed by the vendor of the imitated program is its own
        // (e.g. taskhost.exe next to taskhostw.exe).
        if (info.verifyStatus == VerifyStatus::Ok)
        {
            bool vendor_signed = false;

            for (const QString &vendor : target.second)
            {
                if (info.signer.contains(vendor, Qt::CaseInsensitive))
                {
                    vendor_signed = true;
                    break;
                }
            }

            if (vendor_signed)
            {
                continue;
            }
        }

        Finding finding;
        finding.level = ThreatLevel::Malicious;
        finding.text = QCoreApplication::translate("ThreatDetector", "Impersonation: name \"%1\" imitates \"%2.exe\"")
                           .arg(info.exeName, target.first);
        findings.append(finding);
        break;
    }
}

/*
 * Checks whether the author (company name) and the user (account) of a
 * process are legitimate: the author must be backed by a valid signature and
 * the account must fit the program and its location.
 *
 * Parameters:
 * - info: Process to check.
 * - findings: Receives the findings.
 */
void ThreatDetector::checkAuthorAndUser(const ProcessInfo &info, FindingList &findings) const
{
    const QString lower_path = info.path.toLower();
    const bool not_signed = isNotSigned(info.trustError);
    const bool microsoft_signer = info.signer.contains(QLatin1String(MICROSOFT_MARK), Qt::CaseInsensitive);

    auto add = [&findings](ThreatLevel level, const QString &text)
    {
        Finding finding;
        finding.level = level;
        finding.text = text;
        findings.append(finding);
    };

    // Author
    if (isBrokenSignature(info.trustError))
    {
        add(ThreatLevel::Malicious,
            QCoreApplication::translate("ThreatDetector",
                        "Tampered: the signature is broken - %1").arg(info.verifyDetail));
    }
    else if (isUntrustedSignature(info.trustError))
    {
        add(ThreatLevel::Suspicious,
            QCoreApplication::translate("ThreatDetector",
                        "Author not legitimate: signed with a self-made or untrusted certificate"));
    }

    if (info.fileMissing)
    {
        add(ThreatLevel::Suspicious,
            QCoreApplication::translate("ThreatDetector", "Executable was deleted after the process started"));
    }

    // A program that claims a well-known brand must be signed by it
    // (Microsoft also signs drivers and Store apps of other vendors).
    const TrustedBrand *brand_ptr = claimedBrand(info.author);

    if (brand_ptr != nullptr && info.verifyStatus == VerifyStatus::Ok && !microsoft_signer
        && !isBrandSigner(*brand_ptr, info.signer))
    {
        add(ThreatLevel::Suspicious,
            QCoreApplication::translate("ThreatDetector",
                        "Author not legitimate: claims \"%1\" but is signed by \"%2\"")
                .arg(info.author, info.signer));
    }
    else if (brand_ptr != nullptr && not_signed)
    {
        add(ThreatLevel::Suspicious,
            QCoreApplication::translate("ThreatDetector",
                        "Author not legitimate: claims \"%1\" but is not signed").arg(info.author));
    }

    // Unsigned programs installed by an administrator (Windows and Program
    // Files folders) are common; elsewhere nobody vouches for them.
    const bool outside_trusted = !lower_path.isEmpty() && !isTrustedLocation(lower_path);

    if (not_signed && outside_trusted && info.author.isEmpty())
    {
        add(ThreatLevel::Suspicious,
            QCoreApplication::translate("ThreatDetector",
                        "Unknown author: executable is not signed and names no company"));
    }

    if (not_signed && !lower_path.isEmpty() && isUserWritable(lower_path))
    {
        add(ThreatLevel::Suspicious,
            QCoreApplication::translate("ThreatDetector", "Unsigned program started from a user-writable folder"));
    }

    if (info.isService && !lower_path.isEmpty() && !isTrustedLocation(lower_path)
        && info.verifyStatus != VerifyStatus::Ok)
    {
        add(ThreatLevel::Suspicious,
            QCoreApplication::translate("ThreatDetector",
                        "Unverified service binary outside the Windows and Program Files folders"));
    }

    // User
    const bool system_account = info.userSid == QLatin1String(SYSTEM_SID);

    if (not_signed && outside_trusted && (system_account || info.elevated == 1))
    {
        add(ThreatLevel::Suspicious,
            system_account
                ? QCoreApplication::translate("ThreatDetector",
                            "User not legitimate: unsigned program running with SYSTEM rights")
                : QCoreApplication::translate("ThreatDetector",
                            "User not legitimate: unsigned program running with administrator rights"));
    }

    if (system_account && lower_path.contains(QStringLiteral(":\\users\\")))
    {
        add(ThreatLevel::Suspicious,
            QCoreApplication::translate("ThreatDetector",
                        "User not legitimate: runs as SYSTEM from a user profile folder"));
    }

    if (info.isService && info.userSid.startsWith(QLatin1String(PERSONAL_SID_PREFIX))
        && !lower_path.isEmpty() && !lower_path.startsWith(m_windows_dir))
    {
        add(ThreatLevel::Suspicious,
            QCoreApplication::translate("ThreatDetector",
                        "User not legitimate: service runs under the personal account %1")
                .arg(info.user.isEmpty() ? info.userSid : info.user));
    }

    if (info.accountMismatch)
    {
        add(ThreatLevel::Suspicious, QCoreApplication::translate("ThreatDetector",
                    "User not legitimate: %1").arg(info.verifyDetail));
    }
}

/*
 * Tells whether an executable runs from a folder every user can write to,
 * where legitimate software is not installed.
 *
 * Parameters:
 * - lower_path: Full executable path in lower case.
 *
 * Returns: True for temporary, download, public and recycle bin folders and
 * the root of ProgramData.
 */
bool ThreatDetector::isUserWritable(const QString &lower_path) const
{
    for (const char *mark_ptr : USER_WRITABLE_MARKS)
    {
        if (lower_path.contains(QLatin1String(mark_ptr)))
        {
            return true;
        }
    }

    // Directly inside ProgramData (installed software uses a subfolder).
    return !m_program_data_dir.isEmpty() && lower_path.startsWith(m_program_data_dir)
           && !lower_path.mid(m_program_data_dir.size()).contains(QLatin1Char('\\'));
}

/*
 * Tells whether an executable is installed where only administrators can
 * write: the Windows folder, Program Files, or Microsoft's ProgramData
 * folder (Microsoft Defender).
 *
 * Parameters:
 * - lower_path: Full executable path in lower case.
 *
 * Returns: True for a protected installation folder.
 */
bool ThreatDetector::isTrustedLocation(const QString &lower_path) const
{
    if (!m_windows_dir.isEmpty() && lower_path.startsWith(m_windows_dir))
    {
        return true;
    }

    for (const QString &folder : m_program_dirs)
    {
        if (lower_path.startsWith(folder))
        {
            return true;
        }
    }

    return !m_program_data_dir.isEmpty()
           && lower_path.startsWith(m_program_data_dir + QStringLiteral("microsoft\\"));
}

/*
 * Tells whether a process is a Windows application or service: its author
 * is "Microsoft" or "Microsoft Corporation" (kernel processes get Microsoft
 * Corporation as author). The caller also requires trust NORMAL, so a
 * program that only claims Microsoft as author without Microsoft's signature
 * (a SUSPICIOUS finding) is never treated as one. The System Idle Process has
 * its own setting and is not counted.
 *
 * Parameters:
 * - info: Process to check.
 *
 * Returns: True for a Windows application or service.
 */
bool ThreatDetector::isWindowsProcess(const ProcessInfo &info) const
{
    if (info.pid == 0)
    {
        return false;
    }

    const QString author = info.author.trimmed();

    return author.compare(QLatin1String(WINDOWS_AUTHORS[0]), Qt::CaseInsensitive) == 0
           || author.compare(QLatin1String(WINDOWS_AUTHORS[1]), Qt::CaseInsensitive) == 0;
}

/*
 * Tells whether an executable is inside System32 or SysWOW64.
 *
 * Parameters:
 * - lower_path: Full executable path in lower case.
 *
 * Returns: True for the system folders and their subfolders.
 */
bool ThreatDetector::isSystemLocation(const QString &lower_path) const
{
    for (const QString &folder : m_system_dirs)
    {
        if (lower_path.startsWith(folder))
        {
            return true;
        }
    }

    return false;
}
