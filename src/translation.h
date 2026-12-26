// Translation - languages of the user interface: the list of supported
// languages (all official languages of the European Union), the language of
// Windows, and the translator that is installed into the application.

#pragma once

#include <QString>
#include <QStringList>

// Selects the language of the user interface. The texts are built into the
// application (:/i18n/mund_<code>.qm); English is the source language and
// needs no translation file.
class Translation
{
public:
    static QStringList languageNames();
    static int languageCount();
    static QString languageCode(int index);
    static int indexOfCode(const QString &code);
    static int systemLanguageIndex();

    static void install(int index);
    static int currentIndex();
    static QString currentCode();
};
