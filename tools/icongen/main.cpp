// Mund icon generator.
//
// Renders the SVG logo into PNG files of the standard Windows icon sizes and
// packs them into a single multi-resolution .ico file (PNG-compressed entries,
// supported since Windows Vista).
//
// Usage: mund_icongen <logo.svg> <output-dir>

#include <QBuffer>
#include <QByteArray>
#include <QDir>
#include <QFile>
#include <QGuiApplication>
#include <QImage>
#include <QList>
#include <QPainter>
#include <QSvgRenderer>
#include <QtEndian>

#include <cstdio>

namespace
{

// Icon sizes in pixels that are generated as PNG files and packed into the .ico
const QList<int> ICON_SIZES = {16, 20, 24, 32, 40, 48, 64, 128, 256};

// Size of the .ico file header in bytes
constexpr int ICO_HEADER_SIZE = 6;

// Size of one .ico directory entry in bytes
constexpr int ICO_ENTRY_SIZE = 16;

/*
 * Renders the SVG logo into a square PNG image.
 *
 * Parameters:
 * - renderer: SVG renderer holding the logo.
 * - size: Width and height of the image in pixels.
 *
 * Returns: PNG-encoded image data.
 */
QByteArray renderPng(QSvgRenderer &renderer, int size)
{
    QImage image(size, size, QImage::Format_ARGB32_Premultiplied);
    image.fill(Qt::transparent);

    QPainter painter(&image);
    painter.setRenderHint(QPainter::Antialiasing);
    painter.setRenderHint(QPainter::SmoothPixmapTransform);
    renderer.render(&painter);
    painter.end();

    QByteArray png;
    QBuffer buffer(&png);
    buffer.open(QIODevice::WriteOnly);
    image.save(&buffer, "PNG");

    return png;
}

/*
 * Appends a 16-bit little-endian value.
 *
 * Parameters:
 * - out: Buffer to append to.
 * - value: Value to append.
 */
void appendLe16(QByteArray &out, quint16 value)
{
    const quint16 le = qToLittleEndian(value);
    out.append(reinterpret_cast<const char *>(&le), sizeof(le));
}

/*
 * Appends a 32-bit little-endian value.
 *
 * Parameters:
 * - out: Buffer to append to.
 * - value: Value to append.
 */
void appendLe32(QByteArray &out, quint32 value)
{
    const quint32 le = qToLittleEndian(value);
    out.append(reinterpret_cast<const char *>(&le), sizeof(le));
}

/*
 * Packs PNG images into a multi-resolution .ico file.
 *
 * Parameters:
 * - pngs: PNG-encoded images.
 * - sizes: Pixel size of each image, in the same order as pngs.
 *
 * Returns: Contents of the .ico file.
 */
QByteArray buildIco(const QList<QByteArray> &pngs, const QList<int> &sizes)
{
    QByteArray ico;
    appendLe16(ico, 0);                                  // Reserved
    appendLe16(ico, 1);                                  // Type: icon
    appendLe16(ico, static_cast<quint16>(pngs.size()));  // Image count

    quint32 offset = ICO_HEADER_SIZE + ICO_ENTRY_SIZE * pngs.size();

    for (int i = 0; i < pngs.size(); ++i)
    {
        const int size = sizes.at(i);
        ico.append(static_cast<char>(size >= 256 ? 0 : size));  // Width
        ico.append(static_cast<char>(size >= 256 ? 0 : size));  // Height
        ico.append('\0');                                       // Palette
        ico.append('\0');                                       // Reserved
        appendLe16(ico, 1);                                     // Planes
        appendLe16(ico, 32);                                    // Bits per pixel
        appendLe32(ico, static_cast<quint32>(pngs.at(i).size()));
        appendLe32(ico, offset);
        offset += static_cast<quint32>(pngs.at(i).size());
    }

    for (const QByteArray &png : pngs)
    {
        ico.append(png);
    }

    return ico;
}

/*
 * Writes data to a file, replacing its contents.
 *
 * Parameters:
 * - path: File to write.
 * - data: Data to write.
 *
 * Returns: True on success, false if the file cannot be opened.
 */
bool writeFile(const QString &path, const QByteArray &data)
{
    QFile file(path);

    if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate))
    {
        std::fprintf(stderr, "Cannot write %s\n", qPrintable(path));

        return false;
    }

    file.write(data);

    return true;
}

}  // namespace

/*
 * Tool entry point.
 *
 * Parameters:
 * - argc: Number of command line arguments.
 * - argv_ptr_ptr: Command line arguments (logo SVG and output directory).
 *
 * Returns: 0 on success, 1 on error.
 */
int main(int argc, char **argv_ptr_ptr)
{
    QGuiApplication app(argc, argv_ptr_ptr);

    if (argc != 3)
    {
        std::fprintf(stderr, "Usage: mund_icongen <logo.svg> <output-dir>\n");

        return 1;
    }

    QSvgRenderer renderer(QString::fromLocal8Bit(argv_ptr_ptr[1]));

    if (!renderer.isValid())
    {
        std::fprintf(stderr, "Invalid SVG: %s\n", argv_ptr_ptr[1]);

        return 1;
    }

    const QDir out_dir(QString::fromLocal8Bit(argv_ptr_ptr[2]));
    QList<QByteArray> pngs;

    for (const int size : ICON_SIZES)
    {
        const QByteArray png = renderPng(renderer, size);

        if (!writeFile(out_dir.filePath(QStringLiteral("mund_%1.png").arg(size)), png))
        {
            return 1;
        }

        pngs.append(png);
    }

    if (!writeFile(out_dir.filePath(QStringLiteral("mund.ico")), buildIco(pngs, ICON_SIZES)))
    {
        return 1;
    }

    std::printf("Generated %lld icon sizes in %s\n",
                static_cast<long long>(ICON_SIZES.size()), argv_ptr_ptr[2]);

    return 0;
}
