#include "firewall.h"

#include <windows.h>
#include <netfw.h>
#include <oleauto.h>

#include <atomic>
#include <iterator>

#include <QCoreApplication>
#include <QFileInfo>
#include <QHash>

namespace
{

// Class of the Windows firewall policy object (HNetCfg.FwPolicy2)
constexpr GUID FIREWALL_POLICY_CLSID = {0xe2b3c97f, 0x6ae1, 0x41ac,
                                        {0x81, 0x7a, 0xf6, 0xf9, 0x21, 0x66, 0xd7, 0xdd}};

// Interface INetFwPolicy2
constexpr GUID FIREWALL_POLICY_IID = {0x98325047, 0xc671, 0x4174,
                                      {0x8d, 0x81, 0xde, 0xfc, 0xd3, 0xf0, 0x31, 0x86}};

// Class of a firewall rule object (HNetCfg.FWRule)
constexpr GUID FIREWALL_RULE_CLSID = {0x2c5bc43e, 0x3369, 0x4c33,
                                      {0xab, 0x0c, 0xbe, 0x94, 0x69, 0x67, 0x7a, 0xf4}};

// Interface INetFwRule
constexpr GUID FIREWALL_RULE_IID = {0xaf230d27, 0xbaba, 0x4e42,
                                    {0xac, 0xed, 0xf5, 0x24, 0xf2, 0x2c, 0xfc, 0xe2}};

// Rule group of all rules created by Mund
constexpr char RULE_GROUP[] = "Mund";

// Description of all rules created by Mund
constexpr char RULE_DESCRIPTION[] = "Network traffic blocked by Mund (Windows protector)";

// Separator between the executable path and the service name in a match key
constexpr char KEY_SEPARATOR = '|';

// Placeholder for "any application" in the match key of a service-only rule
constexpr char ANY_APPLICATION[] = "*";

// Executable that hosts many Windows services in one process
constexpr char SHARED_SERVICE_HOST[] = "svchost.exe";

// True when the firewall rules were changed since the scanner last read them
std::atomic<bool> g_rules_changed(true);

// Initializes COM for the calling thread for the lifetime of the object.
class ComScope
{
public:
    /*
     * Initializes COM (single-threaded apartment). A thread already
     * initialized in another mode keeps it.
     */
    ComScope()
    {
        const HRESULT result = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
        m_uninitialize = SUCCEEDED(result);
        m_ready = m_uninitialize || result == RPC_E_CHANGED_MODE;
    }

    /*
     * Releases COM if this object initialized it.
     */
    ~ComScope()
    {
        if (m_uninitialize)
        {
            CoUninitialize();
        }
    }

    /*
     * Tells whether COM can be used on this thread.
     *
     * Returns: True when COM is initialized.
     */
    bool ready() const
    {
        return m_ready;
    }

private:
    // True when the destructor must call CoUninitialize()
    bool m_uninitialize = false;

    // True when COM can be used
    bool m_ready = false;
};

// Owns a COM interface pointer and releases it.
template <typename Interface>
class ComPtr
{
public:
    ComPtr() = default;
    ComPtr(const ComPtr &) = delete;
    ComPtr &operator=(const ComPtr &) = delete;

    /*
     * Releases the interface.
     */
    ~ComPtr()
    {
        if (m_ptr != nullptr)
        {
            m_ptr->Release();
        }
    }

    /*
     * Returns the interface.
     *
     * Returns: Interface pointer (may be nullptr).
     */
    Interface *get() const
    {
        return m_ptr;
    }

    /*
     * Gives access to the interface members.
     *
     * Returns: Interface pointer.
     */
    Interface *operator->() const
    {
        return m_ptr;
    }

    /*
     * Returns the address for a function that creates the interface.
     *
     * Returns: Address of the internal pointer (must be empty).
     */
    Interface **out()
    {
        return &m_ptr;
    }

private:
    // Owned interface (nullptr when empty)
    Interface *m_ptr = nullptr;
};

// Owns a BSTR created from a QString.
class Bstr
{
public:
    /*
     * Creates the BSTR.
     *
     * Parameters:
     * - text: Text to copy.
     */
    explicit Bstr(const QString &text)
        : m_bstr(SysAllocString(reinterpret_cast<const OLECHAR *>(text.utf16())))
    {
    }

    Bstr(const Bstr &) = delete;
    Bstr &operator=(const Bstr &) = delete;

    /*
     * Frees the BSTR.
     */
    ~Bstr()
    {
        SysFreeString(m_bstr);
    }

    /*
     * Returns the BSTR.
     *
     * Returns: BSTR owned by this object.
     */
    BSTR get() const
    {
        return m_bstr;
    }

private:
    // Owned string
    BSTR m_bstr;
};

/*
 * Converts a BSTR returned by COM to a QString and frees it.
 *
 * Parameters:
 * - bstr: String to take over (may be nullptr).
 *
 * Returns: Copy of the text.
 */
QString takeBstr(BSTR bstr)
{
    if (bstr == nullptr)
    {
        return QString();
    }

    const QString text = QString::fromWCharArray(bstr, static_cast<int>(SysStringLen(bstr)));
    SysFreeString(bstr);

    return text;
}

/*
 * Normalizes an executable path for comparison: expands environment
 * variables ("%SystemRoot%\system32\svchost.exe") and converts it to lower
 * case.
 *
 * Parameters:
 * - path: Path from a firewall rule or a process.
 *
 * Returns: Normalized path (empty for an empty path).
 */
QString normalizePath(const QString &path)
{
    if (path.isEmpty())
    {
        return QString();
    }

    QString expanded = path;

    if (path.contains(QLatin1Char('%')))
    {
        wchar_t buffer[MAX_PATH * 4];
        const DWORD length = ExpandEnvironmentStringsW(reinterpret_cast<LPCWSTR>(path.utf16()), buffer,
                                                       static_cast<DWORD>(std::size(buffer)));

        if (length > 0 && length <= std::size(buffer))
        {
            expanded = QString::fromWCharArray(buffer);
        }
    }

    return expanded.toLower();
}

/*
 * Builds the match key of a rule or a process.
 *
 * Parameters:
 * - path: Normalized executable path, or empty for any application.
 * - service: Service name (lower case), or empty for the whole application.
 *
 * Returns: "path", "path|service" or "*|service".
 */
QString matchKey(const QString &path, const QString &service)
{
    if (service.isEmpty())
    {
        return path;
    }

    return (path.isEmpty() ? QString::fromLatin1(ANY_APPLICATION) : path) + QLatin1Char(KEY_SEPARATOR)
           + service;
}

/*
 * Turns a COM error of the firewall into a message for the user.
 *
 * Parameters:
 * - result: Failed HRESULT.
 *
 * Returns: Explanation.
 */
QString errorText(HRESULT result)
{
    if (result == E_ACCESSDENIED || result == HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED))
    {
        return QCoreApplication::translate("Firewall",
                    "Administrator rights are required to change the Windows firewall");
    }

    return QCoreApplication::translate("Firewall", "Windows firewall error 0x%1")
        .arg(static_cast<quint32>(result), 8, 16, QLatin1Char('0'));
}

/*
 * Opens the rule collection of the local firewall policy.
 *
 * Parameters:
 * - rules: Receives the rule collection.
 *
 * Returns: S_OK, or the COM error.
 */
HRESULT openRules(ComPtr<INetFwRules> &rules)
{
    ComPtr<INetFwPolicy2> policy;
    HRESULT result = CoCreateInstance(FIREWALL_POLICY_CLSID, nullptr, CLSCTX_INPROC_SERVER,
                                      FIREWALL_POLICY_IID, reinterpret_cast<void **>(policy.out()));

    if (FAILED(result))
    {
        return result;
    }

    result = policy->get_Rules(rules.out());

    return result;
}

// One firewall rule as read from the policy.
struct RuleInfo
{
    // Rule name
    QString name;

    // Rule group (e.g. "Mund")
    QString grouping;

    // Normalized executable path (empty for any application)
    QString path;

    // Service name in lower case (empty for the whole application)
    QString service;

    // True when the rule is enabled
    bool enabled = false;

    // True when the rule blocks traffic
    bool blocks = false;
};

/*
 * Reads the main properties of a rule.
 *
 * Parameters:
 * - rule_ptr: Rule to read.
 *
 * Returns: Rule properties.
 */
RuleInfo readRule(INetFwRule *rule_ptr)
{
    RuleInfo info;
    BSTR text = nullptr;

    if (SUCCEEDED(rule_ptr->get_Name(&text)))
    {
        info.name = takeBstr(text);
    }

    text = nullptr;

    if (SUCCEEDED(rule_ptr->get_Grouping(&text)))
    {
        info.grouping = takeBstr(text);
    }

    text = nullptr;

    if (SUCCEEDED(rule_ptr->get_ApplicationName(&text)))
    {
        info.path = normalizePath(takeBstr(text));
    }

    text = nullptr;

    if (SUCCEEDED(rule_ptr->get_ServiceName(&text)))
    {
        info.service = takeBstr(text).toLower();

        if (info.service == QLatin1String(ANY_APPLICATION))
        {
            info.service.clear();
        }
    }

    VARIANT_BOOL enabled = VARIANT_FALSE;

    if (SUCCEEDED(rule_ptr->get_Enabled(&enabled)))
    {
        info.enabled = enabled != VARIANT_FALSE;
    }

    NET_FW_ACTION action = NET_FW_ACTION_ALLOW;

    if (SUCCEEDED(rule_ptr->get_Action(&action)))
    {
        info.blocks = action == NET_FW_ACTION_BLOCK;
    }

    return info;
}

/*
 * Calls a function for every rule of the firewall.
 *
 * Parameters:
 * - rules: Rule collection.
 * - visit: Called with the rule interface and its properties.
 *
 * Returns: S_OK, or the COM error.
 */
template <typename Visitor>
HRESULT forEachRule(INetFwRules *rules_ptr, Visitor visit)
{
    ComPtr<IUnknown> enumerator_unknown;
    HRESULT result = rules_ptr->get__NewEnum(enumerator_unknown.out());

    if (FAILED(result))
    {
        return result;
    }

    ComPtr<IEnumVARIANT> enumerator;
    result = enumerator_unknown->QueryInterface(IID_IEnumVARIANT, reinterpret_cast<void **>(enumerator.out()));

    if (FAILED(result))
    {
        return result;
    }

    VARIANT item;
    VariantInit(&item);
    ULONG fetched = 0;

    while (enumerator->Next(1, &item, &fetched) == S_OK && fetched == 1)
    {
        if (item.vt == VT_DISPATCH && item.pdispVal != nullptr)
        {
            ComPtr<INetFwRule> rule;

            if (SUCCEEDED(item.pdispVal->QueryInterface(FIREWALL_RULE_IID,
                                                        reinterpret_cast<void **>(rule.out()))))
            {
                visit(rule.get(), readRule(rule.get()));
            }
        }

        VariantClear(&item);
    }

    return S_OK;
}

/*
 * Tells whether a block rule applies to an application or its services.
 *
 * Parameters:
 * - rule: Rule properties.
 * - path: Normalized executable path.
 * - services: Service names in lower case (empty for an application).
 *
 * Returns: True when the rule blocks the application or one of its services.
 */
bool ruleMatches(const RuleInfo &rule, const QString &path, const QStringList &services)
{
    if (!rule.blocks || !rule.enabled)
    {
        return false;
    }

    if (rule.service.isEmpty())
    {
        return !rule.path.isEmpty() && rule.path == path;
    }

    return (rule.path.isEmpty() || rule.path == path) && services.contains(rule.service);
}

/*
 * Adds one block rule.
 *
 * Parameters:
 * - rules_ptr: Rule collection.
 * - name: Rule name.
 * - path: Executable path.
 * - service: Service name, or empty for the whole application.
 * - direction: Inbound or outbound.
 *
 * Returns: S_OK, or the COM error.
 */
HRESULT addBlockRule(INetFwRules *rules_ptr, const QString &name, const QString &path,
                     const QString &service, NET_FW_RULE_DIRECTION direction)
{
    ComPtr<INetFwRule> rule;
    HRESULT result = CoCreateInstance(FIREWALL_RULE_CLSID, nullptr, CLSCTX_INPROC_SERVER,
                                      FIREWALL_RULE_IID, reinterpret_cast<void **>(rule.out()));

    if (FAILED(result))
    {
        return result;
    }

    const Bstr name_bstr(name);
    const Bstr description_bstr(QString::fromLatin1(RULE_DESCRIPTION));
    const Bstr grouping_bstr(QString::fromLatin1(RULE_GROUP));
    const Bstr path_bstr(path);
    rule->put_Name(name_bstr.get());
    rule->put_Description(description_bstr.get());
    rule->put_Grouping(grouping_bstr.get());
    rule->put_ApplicationName(path_bstr.get());

    if (!service.isEmpty())
    {
        const Bstr service_bstr(service);
        rule->put_ServiceName(service_bstr.get());
    }

    rule->put_Direction(direction);
    rule->put_Action(NET_FW_ACTION_BLOCK);
    rule->put_Profiles(NET_FW_PROFILE2_ALL);
    rule->put_Enabled(VARIANT_TRUE);

    result = rules_ptr->Add(rule.get());

    return result;
}

/*
 * Removes all rules with a name (the API removes one rule per call).
 *
 * Parameters:
 * - rules_ptr: Rule collection.
 * - name: Rule name.
 * - count: Number of rules with that name.
 *
 * Returns: Number of rules removed.
 */
int removeRules(INetFwRules *rules_ptr, const QString &name, int count)
{
    const Bstr name_bstr(name);
    int removed = 0;

    for (int i = 0; i < count; ++i)
    {
        if (FAILED(rules_ptr->Remove(name_bstr.get())))
        {
            break;
        }

        ++removed;
    }

    return removed;
}

}  // namespace

/*
 * Reads all enabled block rules of the Windows firewall that name an
 * application or a service.
 *
 * Parameters:
 * - ok_ptr: Receives true when the rules could be read (may be nullptr).
 *
 * Returns: Match keys of the block rules (empty on failure).
 */
Firewall::BlockedKeys Firewall::readBlockedKeys(bool *ok_ptr)
{
    BlockedKeys keys;
    const ComScope com;
    ComPtr<INetFwRules> rules;
    bool ok = com.ready() && SUCCEEDED(openRules(rules));

    if (ok)
    {
        ok = SUCCEEDED(forEachRule(rules.get(), [&keys](INetFwRule *, const RuleInfo &rule)
        {
            if (rule.blocks && rule.enabled && (!rule.path.isEmpty() || !rule.service.isEmpty()))
            {
                keys.insert(matchKey(rule.path, rule.service));
            }
        }));
    }

    if (ok_ptr != nullptr)
    {
        *ok_ptr = ok;
    }

    return keys;
}

/*
 * Tells whether an application or its services are blocked.
 *
 * Parameters:
 * - blocked_keys: Result of readBlockedKeys().
 * - path: Full executable path.
 * - service_keys: Names of the services hosted by the process (may be empty).
 *
 * Returns: True when a block rule names the application, or (for a shared
 * service host) one of its services.
 */
bool Firewall::isBlocked(const BlockedKeys &blocked_keys, const QString &path,
                         const QStringList &service_keys)
{
    const QString normalized = normalizePath(path);

    if (normalized.isEmpty())
    {
        return false;
    }

    if (blocked_keys.contains(normalized))
    {
        return true;
    }

    for (const QString &service : service_keys)
    {
        const QString lower = service.toLower();

        if (blocked_keys.contains(matchKey(normalized, lower))
            || blocked_keys.contains(matchKey(QString(), lower)))
        {
            return true;
        }
    }

    return false;
}

/*
 * Tells whether blocking must use per-service rules: a shared service host
 * (svchost.exe) runs many unrelated services, so blocking its executable
 * would cut off all of them.
 *
 * Parameters:
 * - path: Full executable path.
 * - service_keys: Names of the services hosted by the process.
 *
 * Returns: True for svchost.exe processes that host services.
 */
bool Firewall::usesServiceRules(const QString &path, const QStringList &service_keys)
{
    return !service_keys.isEmpty()
           && QFileInfo(path).fileName().compare(QLatin1String(SHARED_SERVICE_HOST), Qt::CaseInsensitive) == 0;
}

/*
 * Blocks all inbound and outbound traffic of an application (or of the
 * services of a shared service host) with new firewall rules.
 *
 * Parameters:
 * - path: Full executable path.
 * - service_keys: Names of the services hosted by the process (may be empty).
 * - display_name: Name shown in the rule names.
 * - message: Receives the result for the user.
 *
 * Returns: True on success.
 */
bool Firewall::block(const QString &path, const QStringList &service_keys, const QString &display_name,
                     QString &message)
{
    if (path.isEmpty())
    {
        message = QCoreApplication::translate("Firewall", "The executable path is not known");

        return false;
    }

    const ComScope com;
    ComPtr<INetFwRules> rules;
    HRESULT result = com.ready() ? openRules(rules) : E_FAIL;

    if (FAILED(result))
    {
        message = errorText(result);

        return false;
    }

    // One rule pair per service of a shared host, otherwise one for the
    // application.
    QStringList services;

    if (usesServiceRules(path, service_keys))
    {
        services = service_keys;
    }
    else
    {
        services.append(QString());
    }

    for (const QString &service : std::as_const(services))
    {
        const QString target = service.isEmpty() ? display_name : service;
        const QString base_name = QStringLiteral("Mund - Block %1").arg(target);
        const NET_FW_RULE_DIRECTION directions[] = {NET_FW_RULE_DIR_IN, NET_FW_RULE_DIR_OUT};

        for (const NET_FW_RULE_DIRECTION direction : directions)
        {
            const QString name = base_name + (direction == NET_FW_RULE_DIR_IN ? QStringLiteral(" (in)")
                                                                              : QStringLiteral(" (out)"));
            result = addBlockRule(rules.get(), name, path, service, direction);

            if (FAILED(result))
            {
                message = errorText(result);
                markChanged();

                return false;
            }
        }
    }

    markChanged();
    message = QCoreApplication::translate("Firewall", "Blocked all network traffic of %1").arg(display_name);

    return true;
}

/*
 * Removes the application (or the services of a shared service host) from
 * the blocked list of the firewall: block rules created by Mund are deleted,
 * other block rules (created by the user or other programs) are disabled so
 * they can be switched on again.
 *
 * Parameters:
 * - path: Full executable path.
 * - service_keys: Names of the services hosted by the process (may be empty).
 * - message: Receives the result for the user.
 *
 * Returns: True when no enabled block rule is left.
 */
bool Firewall::unblock(const QString &path, const QStringList &service_keys, QString &message)
{
    const QString normalized = normalizePath(path);

    if (normalized.isEmpty())
    {
        message = QCoreApplication::translate("Firewall", "The executable path is not known");

        return false;
    }

    const ComScope com;
    ComPtr<INetFwRules> rules;
    HRESULT result = com.ready() ? openRules(rules) : E_FAIL;

    if (FAILED(result))
    {
        message = errorText(result);

        return false;
    }

    QStringList services;

    for (const QString &service : service_keys)
    {
        services.append(service.toLower());
    }

    QHash<QString, int> mund_rules;
    int disabled = 0;
    int failed = 0;
    HRESULT failure = S_OK;

    result = forEachRule(rules.get(), [&](INetFwRule *rule_ptr, const RuleInfo &rule)
    {
        if (!ruleMatches(rule, normalized, services))
        {
            return;
        }

        if (rule.grouping == QLatin1String(RULE_GROUP))
        {
            mund_rules[rule.name] += 1;

            return;
        }

        const HRESULT disable_result = rule_ptr->put_Enabled(VARIANT_FALSE);

        if (SUCCEEDED(disable_result))
        {
            ++disabled;
        }
        else
        {
            ++failed;
            failure = disable_result;
        }
    });

    if (FAILED(result))
    {
        message = errorText(result);

        return false;
    }

    int removed = 0;

    for (auto it = mund_rules.constBegin(); it != mund_rules.constEnd(); ++it)
    {
        const int count = removeRules(rules.get(), it.key(), it.value());
        removed += count;
        failed += it.value() - count;
    }

    markChanged();

    if (removed == 0 && disabled == 0 && failed == 0)
    {
        message = QCoreApplication::translate("Firewall", "No firewall rule blocks this application");

        return true;
    }

    if (failed > 0)
    {
        message = QCoreApplication::translate("Firewall",
                    "%1 firewall rule(s) could not be changed (set by group policy?) - %2")
                      .arg(failed)
                      .arg(FAILED(failure) ? errorText(failure) : QCoreApplication::translate("Firewall",
                                  "access denied"));

        return false;
    }

    message = disabled > 0
                  ? QCoreApplication::translate("Firewall",
                              "Unblocked: removed %1 Mund rule(s), disabled %2 other block rule(s)")
                        .arg(removed)
                        .arg(disabled)
                  : QCoreApplication::translate("Firewall", "Unblocked network traffic");

    return true;
}

/*
 * Tells whether an executable is a critical Windows process whose traffic
 * Mund never blocks, because blocking it could make Windows unusable.
 *
 * Parameters:
 * - exe_name: Executable file name, e.g. "lsass.exe" (any case).
 *
 * Returns: True for a critical Windows process.
 */
bool Firewall::isCriticalExecutable(const QString &exe_name)
{
    // Windows processes whose traffic Mund never blocks (lower case names)
    static const char *const critical_executables[] = {
        "lsass.exe", "lsaiso.exe", "csrss.exe", "smss.exe", "wininit.exe", "services.exe", "winlogon.exe",
    };

    const QString lower_name = exe_name.toLower();

    for (const char *name_ptr : critical_executables)
    {
        if (lower_name == QLatin1String(name_ptr))
        {
            return true;
        }
    }

    return false;
}

/*
 * Notes that the firewall rules changed, so the scanner reads them again.
 */
void Firewall::markChanged()
{
    g_rules_changed.store(true);
}

/*
 * Tells whether the rules changed since the last call, and resets the flag.
 *
 * Returns: True when the rules must be read again.
 */
bool Firewall::takeChanged()
{
    return g_rules_changed.exchange(false);
}
