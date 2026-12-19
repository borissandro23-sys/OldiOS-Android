package sys.borissandro23.oldios;

import java.io.File;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Read-only locator and structural inspector for one 32-bit image in an iOS 6
 * legacy dyld shared cache. It never relocates or executes guest instructions.
 */
public final class DyldSharedCacheImageInspector {
    private static final long MH_MAGIC = 0xfeedfaceL;
    private static final long CPU_TYPE_ARM = 12L;
    private static final long MH_DYLIB = 6L;
    private static final long LC_SEGMENT = 0x1L;
    private static final long LC_SYMTAB = 0x2L;
    private static final long LC_LOAD_DYLIB = 0x0cL;
    private static final long LC_LOAD_WEAK_DYLIB = 0x80000018L;
    private static final long LC_REEXPORT_DYLIB = 0x8000001fL;
    private static final long LC_LOAD_UPWARD_DYLIB = 0x80000023L;
    private static final long HEADER_SIZE = 28L;
    private static final long MAPPING_SIZE = 32L;
    private static final long IMAGE_SIZE = 32L;
    private static final long MAX_MAPPINGS = 64L;
    private static final long MAX_IMAGES = 10000L;
    private static final long MAX_COMMANDS = 8192L;

    private static final class Mapping {
        long address;
        long size;
        long fileOffset;
        long maxProtection;
        long initialProtection;
    }

    private static final class ImageEntry {
        long address;
        long modificationTime;
        long inode;
        long pathOffset;
        String path;
    }

    private DyldSharedCacheImageInspector() {}

    public static String inspect(File cache, String requestedPath) {
        StringBuilder report = new StringBuilder("DYLD SHARED CACHE IMAGE AUDIT\n");
        if (cache == null || !cache.isFile()) {
            return report.append("Статус: FAIL\nShared cache не найден.").toString();
        }
        if (requestedPath == null || !requestedPath.startsWith("/")) {
            return report.append("Статус: FAIL\nНужен абсолютный путь образа.").toString();
        }

        try (RandomAccessFile in = new RandomAccessFile(cache, "r")) {
            long length = in.length();
            if (length < 112L) throw new IOException("Файл короче legacy cache header.");
            String magic = asciiAt(in, 0L, 16);
            if (!magic.startsWith("dyld_v1") || !magic.contains("armv7")) {
                throw new IOException("Ожидался legacy dyld_v1 armv7; найдено: " + magic);
            }

            long mappingOffset = u32At(in, 16L);
            long mappingCount = u32At(in, 20L);
            long imagesOffset = u32At(in, 24L);
            long imageCount = u32At(in, 28L);
            checkTable(mappingOffset, mappingCount, MAPPING_SIZE, MAX_MAPPINGS, length, "mappings");
            checkTable(imagesOffset, imageCount, IMAGE_SIZE, MAX_IMAGES, length, "images");

            List<Mapping> mappings = new ArrayList<>();
            for (long i = 0; i < mappingCount; i++) {
                long p = mappingOffset + i * MAPPING_SIZE;
                Mapping m = new Mapping();
                m.address = nonNegativeLongAt(in, p);
                m.size = nonNegativeLongAt(in, p + 8L);
                m.fileOffset = nonNegativeLongAt(in, p + 16L);
                m.maxProtection = u32At(in, p + 24L);
                m.initialProtection = u32At(in, p + 28L);
                if (m.size == 0L || !rangeOk(m.fileOffset, m.size, length) ||
                    m.address > Long.MAX_VALUE - m.size) {
                    throw new IOException("Mapping #" + i + " имеет некорректные границы.");
                }
                mappings.add(m);
            }

            ImageEntry selected = null;
            for (long i = 0; i < imageCount; i++) {
                long p = imagesOffset + i * IMAGE_SIZE;
                ImageEntry entry = new ImageEntry();
                entry.address = nonNegativeLongAt(in, p);
                entry.modificationTime = nonNegativeLongAt(in, p + 8L);
                entry.inode = nonNegativeLongAt(in, p + 16L);
                entry.pathOffset = u32At(in, p + 24L);
                if (entry.pathOffset >= length) throw new IOException("Image path offset вне файла.");
                entry.path = cStringAt(in, entry.pathOffset, 4096);
                if (requestedPath.equals(entry.path)) {
                    if (selected != null) throw new IOException("Путь образа встречается в image table повторно.");
                    selected = entry;
                }
            }

            report.append("Cache: ").append(cache.getName()).append("\n")
                .append("Размер: ").append(length).append(" bytes\n")
                .append("Mappings: ").append(mappingCount).append("; images: ").append(imageCount).append("\n")
                .append("Цель: ").append(requestedPath).append("\n");
            if (selected == null) {
                return report.append("Статус: NOT_FOUND\nОбраз отсутствует в image table.").toString();
            }

            long headerOffset = translate(selected.address, HEADER_SIZE, mappings);
            if (headerOffset < 0L) throw new IOException("Адрес Mach-O header не попадает в cache mapping.");
            if (!rangeOk(headerOffset, HEADER_SIZE, length)) throw new IOException("Mach-O header выходит за файл.");
            if (u32At(in, headerOffset) != MH_MAGIC) throw new IOException("По imageLoadAddress нет 32-bit little-endian Mach-O header.");

            long cpu = u32At(in, headerOffset + 4L);
            long subtype = u32At(in, headerOffset + 8L);
            long fileType = u32At(in, headerOffset + 12L);
            long commandCount = u32At(in, headerOffset + 16L);
            long commandBytes = u32At(in, headerOffset + 20L);
            if (cpu != CPU_TYPE_ARM) throw new IOException("Образ не CPU_TYPE_ARM.");
            if (fileType != MH_DYLIB) throw new IOException("Образ найден, но тип Mach-O не MH_DYLIB: " + fileType);
            if (commandCount > MAX_COMMANDS || commandBytes > 16L * 1024L * 1024L ||
                !rangeOk(headerOffset + HEADER_SIZE, commandBytes, length)) {
                throw new IOException("Load-command area имеет некорректные границы.");
            }

            report.append("Статус: IMAGE_FOUND\n")
                .append("Image load address: 0x").append(hex(selected.address)).append("\n")
                .append("Mach-O file offset: 0x").append(hex(headerOffset)).append("\n")
                .append("CPU: ARM; subtype: ").append(subtype & 0x00ffffffL)
                .append("; file type: MH_DYLIB\n")
                .append("Load commands: ").append(commandCount)
                .append("; bytes: ").append(commandBytes).append("\n");

            long cursor = headerOffset + HEADER_SIZE;
            long commandEnd = cursor + commandBytes;
            int segmentCount = 0;
            int mappedSegments = 0;
            int dependencyCount = 0;
            boolean hasSymtab = false;
            for (long i = 0; i < commandCount; i++) {
                if (!rangeOk(cursor, 8L, commandEnd)) throw new IOException("Обрезан заголовок load command #" + i);
                long command = u32At(in, cursor);
                long size = u32At(in, cursor + 4L);
                if (size < 8L || !rangeOk(cursor, size, commandEnd)) {
                    throw new IOException("Некорректный cmdsize у load command #" + i);
                }

                if (command == LC_SEGMENT) {
                    if (size < 56L) throw new IOException("LC_SEGMENT короче 56 bytes.");
                    String name = fixedNameAt(in, cursor + 8L, 16);
                    long vmAddress = u32At(in, cursor + 24L);
                    long vmSize = u32At(in, cursor + 28L);
                    long fileSize = u32At(in, cursor + 36L);
                    long initProtection = u32At(in, cursor + 44L);
                    long sections = u32At(in, cursor + 48L);
                    if (56L + sections * 68L > size || fileSize > vmSize ||
                        vmAddress > Long.MAX_VALUE - vmSize) {
                        throw new IOException("Некорректные размеры сегмента " + name);
                    }
                    segmentCount++;
                    boolean covered = vmSize == 0L || coversVmRange(vmAddress, vmSize, mappings);
                    if (covered) mappedSegments++;
                    report.append("SEGMENT ").append(name)
                        .append(" vm=0x").append(hex(vmAddress))
                        .append(" size=0x").append(hex(vmSize))
                        .append(" fileSize=0x").append(hex(fileSize))
                        .append(" initprot=").append(initProtection)
                        .append(" cache-map=").append(covered ? "OK" : "GAP").append("\n");
                } else if (command == LC_LOAD_DYLIB || command == LC_LOAD_WEAK_DYLIB ||
                           command == LC_REEXPORT_DYLIB || command == LC_LOAD_UPWARD_DYLIB) {
                    if (size < 24L) throw new IOException("Слишком короткий LC_LOAD_DYLIB.");
                    long nameOffset = u32At(in, cursor + 8L);
                    if (nameOffset >= size) throw new IOException("Имя зависимости вне load command.");
                    String dependency = cStringAt(in, cursor + nameOffset, (int)Math.min(4096L, size - nameOffset));
                    if (dependency.isEmpty()) throw new IOException("Пустое имя зависимости.");
                    dependencyCount++;
                    report.append("DYLIB ").append(dependency).append("\n");
                } else if (command == LC_SYMTAB) {
                    if (size < 24L) throw new IOException("Слишком короткий LC_SYMTAB.");
                    long symbolOffset = u32At(in, cursor + 8L);
                    long symbolCount = u32At(in, cursor + 12L);
                    long stringOffset = u32At(in, cursor + 16L);
                    long stringSize = u32At(in, cursor + 20L);
                    hasSymtab = true;
                    report.append("SYMTAB nsyms=").append(symbolCount)
                        .append(" symoff=0x").append(hex(symbolOffset))
                        .append(" stroff=0x").append(hex(stringOffset))
                        .append(" strsize=").append(stringSize).append("\n");
                }
                cursor += size;
            }
            if (cursor != commandEnd) throw new IOException("Сумма cmdsize не совпала с sizeofcmds.");
            report.append("Сегментов: ").append(segmentCount)
                .append("; покрыты mappings: ").append(mappedSegments)
                .append("; зависимостей: ").append(dependencyCount).append("\n")
                .append("LC_SYMTAB: ").append(hasSymtab ? "есть (диапазоны требуют отдельной проверки)" : "нет").append("\n")
                .append("Режим: read-only structural mapping; rebases/binds не применялись; код не запускался.");
            if (segmentCount == 0 || mappedSegments != segmentCount) {
                report.append("\nРезультат: WARNING, не все сегменты покрыты cache mappings.");
            } else {
                report.append("\nРезультат: STRUCTURE_OK, образ найден и сегменты сопоставлены с mappings.");
            }
            return report.toString();
        } catch (Exception e) {
            return report.append("Статус: ERROR\n")
                .append(e.getClass().getSimpleName()).append(": ").append(e.getMessage()).toString();
        }
    }

    private static boolean coversVmRange(long address, long size, List<Mapping> mappings) {
        long cursor = address;
        long end = address + size;
        while (cursor < end) {
            Mapping found = null;
            for (Mapping mapping : mappings) {
                if (cursor >= mapping.address && cursor < mapping.address + mapping.size) {
                    found = mapping;
                    break;
                }
            }
            if (found == null) return false;
            long next = Math.min(end, found.address + found.size);
            if (next <= cursor) return false;
            cursor = next;
        }
        return true;
    }

    private static long translate(long address, long size, List<Mapping> mappings) {
        for (Mapping mapping : mappings) {
            if (address >= mapping.address && size <= mapping.size - (address - mapping.address)) {
                return mapping.fileOffset + (address - mapping.address);
            }
        }
        return -1L;
    }

    private static void checkTable(long offset, long count, long itemSize, long maximum,
                                   long fileSize, String name) throws IOException {
        if (count == 0L || count > maximum || offset > fileSize ||
            count > (fileSize - offset) / itemSize) {
            throw new IOException("Некорректная таблица " + name + ".");
        }
    }

    private static boolean rangeOk(long offset, long size, long total) {
        return offset >= 0L && size >= 0L && offset <= total && size <= total - offset;
    }

    private static long nonNegativeLongAt(RandomAccessFile in, long offset) throws IOException {
        long value = readLongLE(in, offset);
        if (value < 0L) throw new IOException("64-bit значение превышает поддерживаемый диапазон.");
        return value;
    }

    private static long readLongLE(RandomAccessFile in, long offset) throws IOException {
        in.seek(offset);
        long value = 0L;
        for (int i = 0; i < 8; i++) value |= ((long)in.readUnsignedByte()) << (8 * i);
        return value;
    }

    private static long u32At(RandomAccessFile in, long offset) throws IOException {
        in.seek(offset);
        return (long)in.readUnsignedByte() |
            ((long)in.readUnsignedByte() << 8) |
            ((long)in.readUnsignedByte() << 16) |
            ((long)in.readUnsignedByte() << 24);
    }

    private static String asciiAt(RandomAccessFile in, long offset, int length) throws IOException {
        byte[] bytes = new byte[length];
        in.seek(offset);
        in.readFully(bytes);
        int end = 0;
        while (end < bytes.length && bytes[end] != 0) end++;
        return new String(bytes, 0, end, StandardCharsets.US_ASCII).trim();
    }

    private static String fixedNameAt(RandomAccessFile in, long offset, int length) throws IOException {
        return asciiAt(in, offset, length);
    }

    private static String cStringAt(RandomAccessFile in, long offset, int limit) throws IOException {
        StringBuilder out = new StringBuilder();
        in.seek(offset);
        for (int i = 0; i < limit; i++) {
            int value = in.read();
            if (value <= 0) break;
            out.append((char)value);
        }
        return out.toString();
    }

    private static String hex(long value) {
        return Long.toHexString(value);
    }
}
