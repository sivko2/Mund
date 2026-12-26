#include "translation.h"

#include <QCoreApplication>
#include <QLocale>
#include <QLoggingCategory>
#include <QTranslator>

#include <atomic>
#include <iterator>

// Log category of the user interface language
Q_LOGGING_CATEGORY(lcTranslation, "mund.translation")

namespace
{

// Language of the user interface.
struct Language
{
    // ISO 639-1 code, also part of the translation file name
    const char *code_ptr;

    // Name of the language in the language itself (UTF-8)
    const char *name_ptr;
};

// Official languages of the European Union, in the order used by the EU
// (alphabetical by the native names)
constexpr Language LANGUAGES[] = {
    {"bg", "Български"},   {"es", "Español"},    {"cs", "Čeština"},    {"da", "Dansk"},
    {"de", "Deutsch"},     {"et", "Eesti"},      {"el", "Ελληνικά"},   {"en", "English"},
    {"fr", "Français"},    {"ga", "Gaeilge"},    {"hr", "Hrvatski"},   {"it", "Italiano"},
    {"lv", "Latviešu"},    {"lt", "Lietuvių"},   {"hu", "Magyar"},     {"mt", "Malti"},
    {"nl", "Nederlands"},  {"pl", "Polski"},     {"pt", "Português"},  {"ro", "Română"},
    {"sk", "Slovenčina"},  {"sl", "Slovenščina"}, {"fi", "Suomi"},     {"sv", "Svenska"}};

// Number of supported languages
constexpr int LANGUAGE_COUNT = static_cast<int>(std::size(LANGUAGES));

// Code of the source language, used when Windows uses an unsupported language
constexpr char ENGLISH_CODE[] = "en";

// Texts of the edit menu Qt shows in text fields. Qt has no translations of
// them for several EU languages, so they are part of the Mund translations.
[[maybe_unused]] constexpr const char *QT_EDIT_MENU_TEXTS[] = {
    QT_TRANSLATE_NOOP("UndoAction", "Undo"),     QT_TRANSLATE_NOOP("RedoAction", "Redo"),
    QT_TRANSLATE_NOOP("CutAction", "Cut"),       QT_TRANSLATE_NOOP("CopyAction", "Copy"),
    QT_TRANSLATE_NOOP("PasteAction", "Paste"),   QT_TRANSLATE_NOOP("DeleteAction", "Delete"),
    QT_TRANSLATE_NOOP("SelectAllAction", "Select All")};

// Index of the installed language (read by the scanner thread too), or -1
// before the first install()
std::atomic<int> g_current_index{-1};

}  // namespace

/*
 * Returns the names shown in the Settings window, each in its own language.
 *
 * Returns: List of language names, matching the language indexes.
 */
QStringList Translation::languageNames()
{
    QStringList names;

    for (const Language &language : LANGUAGES)
    {
        names.append(QString::fromUtf8(language.name_ptr));
    }

    return names;
}

/*
 * Returns the number of supported languages.
 *
 * Returns: Number of languages.
 */
int Translation::languageCount()
{
    return LANGUAGE_COUNT;
}

/*
 * Returns the code of a language.
 *
 * Parameters:
 * - index: Index into languageNames().
 *
 * Returns: ISO 639-1 code, for example "sl" (English for an invalid index).
 */
QString Translation::languageCode(int index)
{
    if (index < 0 || index >= LANGUAGE_COUNT)
    {
        return QString::fromLatin1(ENGLISH_CODE);
    }

    return QString::fromLatin1(LANGUAGES[index].code_ptr);
}

/*
 * Finds a language by its code.
 *
 * Parameters:
 * - code: ISO 639-1 code (any case).
 *
 * Returns: Index into languageNames(), or -1 when it is not supported.
 */
int Translation::indexOfCode(const QString &code)
{
    for (int index = 0; index < LANGUAGE_COUNT; ++index)
    {
        if (code.compare(QLatin1String(LANGUAGES[index].code_ptr), Qt::CaseInsensitive) == 0)
        {
            return index;
        }
    }

    return -1;
}

/*
 * Finds the language Windows is displayed in. English is taken when it is not
 * an official language of the European Union.
 *
 * Returns: Index into languageNames().
 */
int Translation::systemLanguageIndex()
{
    // Preferred display languages of the user, the one in use first
    const QStringList ui_languages = QLocale::system().uiLanguages();

    // "sl-Latn-SI" or "sl_SI" -> "sl"
    const QString code = ui_languages.value(0)
                             .replace(QLatin1Char('_'), QLatin1Char('-'))
                             .section(QLatin1Char('-'), 0, 0);
    const int index = indexOfCode(code);

    return index >= 0 ? index : indexOfCode(QString::fromLatin1(ENGLISH_CODE));
}

/*
 * Makes a language the language of the application: all texts requested from
 * now on are translated into it. Must be called in the GUI thread.
 *
 * Parameters:
 * - index: Index into languageNames().
 */
void Translation::install(int index)
{
    // Installed translator (never destroyed before the application)
    static QTranslator *translator_ptr = nullptr;

    if (index == g_current_index.load())
    {
        return;
    }

    if (translator_ptr != nullptr)
    {
        QCoreApplication::removeTranslator(translator_ptr);
        delete translator_ptr;
        translator_ptr = nullptr;
    }

    const QString code = languageCode(index);

    if (code != QLatin1String(ENGLISH_CODE))
    {
        translator_ptr = new QTranslator(QCoreApplication::instance());

        if (translator_ptr->load(QStringLiteral(":/i18n/mund_%1.qm").arg(code)))
        {
            QCoreApplication::installTranslator(translator_ptr);
        }
        else
        {
            qCWarning(lcTranslation) << "No translation for language" << code;
        }
    }

    g_current_index.store(index);
}

/*
 * Returns the installed language. May be called from any thread.
 *
 * Returns: Index into languageNames(), or -1 before the first install().
 */
int Translation::currentIndex()
{
    return g_current_index.load();
}

/*
 * Returns the code of the installed language. May be called from any thread.
 *
 * Returns: ISO 639-1 code, for example "sl".
 */
QString Translation::currentCode()
{
    return languageCode(currentIndex());
}
