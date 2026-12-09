// Mund icon generator.
//
// Renders the SVG logo into PNG files of the standard Windows icon sizes and
// packs them into a single multi-resolution .ico file (PNG-compressed entries,
// supported since Windows Vista). With a third argument it also renders the
// logo images of the MSIX package.
//
// Usage: mund_icongen <logo.svg> <output-dir> [<msix-assets-dir>]

#include <QBuffer>
#include <QByteArray>
#include <QDir>
#include <QFile>
#include <QGuiApplication>
#include <QImage>
#include <QList>
#include <QPainter>
#include <QRectF>
#include <QSvgRenderer>
#include <QtEndian>

#include <cstdio>

namespace
{

// Icon sizes in pixels that are generated as PNG files and packed into the .ico
const QList<int> ICON_SIZES = {16, 20, 24, 32, 40, 48, 64, 128, 256};

// One logo image of the MSIX package.
struct MsixAsset
{
    // File name referenced by the package manifest
    const char *name;

    // Image width in pixels
    int width;

    // Image height in pixels
    int height;

    // Width and height of the logo drawn in the centre, in pixels
    int logo_size;
};

// Logo images of the MSIX package (installer/AppxManifest.xml.in): app list
// icon, Start tiles with the recommended margin, and Store logo
const QList<MsixAsset> MSIX_ASSETS = {
    {"Square44x44Logo.png", 44, 44, 44},
    {"Square150x150Logo.png", 150, 150, 100},
    {"Wide310x150Logo.png", 310, 150, 100},
    {"StoreLogo.png", 50, 50, 50},
};

// Size of the .ico file header in bytes
constexpr int ICO_HEADER_SIZE = 6;

// Size of one .ico directory entry in bytes
constexpr int ICO_ENTRY_SIZE = 16;

/*
 * Renders the SVG logo centred into a transparent PNG image.
 *
 * Parameters:
 * - renderer: SVG renderer holding the logo.
 * - width: Image width in pixels.
 * - height: Image height in pixels.
 * - logo_size: Width and height of the logo in pixels.
 *
 * Returns: PNG-encoded image data.
 */
QByteArray renderPng(QSvgRenderer &renderer, int width, int height, int logo_size)
{
    QImage image(width, height, QImage::Format_ARGB32_Premultiplied);
    image.fill(Qt::transparent);

    QPainter painter(&image);
    painter.setRenderHint(QPainter::Antialiasing);
    painter.setRenderHint(QPainter::SmoothPixmapTransform);
    renderer.render(&painter, QRectF((width - logo_size) / 2.0, (height - logo_size) / 2.0, logo_size, logo_size));
    painter.end();

    QByteArray png;
    QBuffer buffer(&png);
    buffer.open(QIODevice::WriteOnly);
    image.save(&buffer, "PNG");

    return png;
}

/*
 * Renders the SVG logo into a square PNG image filled by the logo.
 *
 * Parameters:
 * - renderer: SVG renderer holding the logo.
 * - size: Width and height of the image in pixels.
 *
 * Returns: PNG-encoded image data.
 */
QByteArray renderPng(QSvgRenderer &renderer, int size)
{
    return renderPng(renderer, size, size, size);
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
 * - argv_ptr_ptr: Command line arguments (logo SVG, output directory and
 *   optional MSIX assets directory).
 *
 * Returns: 0 on success, 1 on error.
 */
int main(int argc, char **argv_ptr_ptr)
{
    QGuiApplication app(argc, argv_ptr_ptr);

    if (argc != 3 && argc != 4)
    {
        std::fprintf(stderr, "Usage: mund_icongen <logo.svg> <output-dir> [<msix-assets-dir>]\n");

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

    if (argc == 4)
    {
        const QDir msix_dir(QString::fromLocal8Bit(argv_ptr_ptr[3]));

        for (const MsixAsset &asset : MSIX_ASSETS)
        {
            const QByteArray png = renderPng(renderer, asset.width, asset.height, asset.logo_size);

            if (!writeFile(msix_dir.filePath(QString::fromLatin1(asset.name)), png))
            {
                return 1;
            }
        }

        std::printf("Generated %lld MSIX logo images in %s\n",
                    static_cast<long long>(MSIX_ASSETS.size()), argv_ptr_ptr[3]);
    }

    return 0;
}
