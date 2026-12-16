package sys.borissandro23.oldios;

import android.util.Base64;
import android.util.Xml;

import org.xmlpull.v1.XmlPullParser;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/** Read-only parser for the UDIF koly trailer and XML/BLKX partition map. */
public final class UdifInspector {
    private static final long KOLY_SIZE = 512;
    private static final int XML_LIMIT = 16 * 1024 * 1024;
    private static final int MISH_HEADER_SIZE = 204;
    private static final int MISH_RUN_SIZE = 40;

    private UdifInspector() {}

    private static final class Partition {
        String name = "unnamed";
        long firstSector;
        long sectorCount;
        int runCount;
        int rawRuns;
        int zeroRuns;
        int compressedRuns;
        boolean valid;
        String error = "";
    }

    public static String inspect(File file) throws Exception {
        if (file == null || !file.isFile()) throw new Exception("Расшифрованный DMG не найден.");
        long length = file.length();
        if (length < KOLY_SIZE) throw new Exception("Файл короче UDIF trailer.");

        try (RandomAccessFile in = new RandomAccessFile(file, "r")) {
            in.seek(length - KOLY_SIZE);
            byte[] trailer = new byte[512];
            in.readFully(trailer);
            if (!ascii(trailer, 0, "koly"))
                throw new Exception("Сигнатура koly отсутствует в последних 512 байтах.");

            long version = u32(trailer, 4);
            long headerSize = u32(trailer, 8);
            long dataForkOffset = u64(trailer, 24);
            long dataForkLength = u64(trailer, 32);
            long xmlOffset = u64(trailer, 216);
            long xmlLength = u64(trailer, 224);
            long totalSectors = u64(trailer, 492);

            if (headerSize != 512) throw new Exception("Неожиданный размер koly header: " + headerSize);
            if (version < 4) throw new Exception("Поддерживаются UDIF trailer версии 4 и выше; получена " + version + ".");
            if (!range(dataForkOffset, dataForkLength, length - KOLY_SIZE))
                throw new Exception("Data fork выходит за границы контейнера.");
            if (xmlLength <= 0 || xmlLength > XML_LIMIT ||
                !range(xmlOffset, xmlLength, length - KOLY_SIZE))
                throw new Exception("XML property list отсутствует, слишком велик или выходит за границы контейнера.");
            if (totalSectors <= 0 || totalSectors > Long.MAX_VALUE / 512)
                throw new Exception("Некорректное число виртуальных секторов.");

            byte[] xml = new byte[(int) xmlLength];
            in.seek(xmlOffset);
            in.readFully(xml);
            List<Partition> partitions = parsePartitions(xml, dataForkLength, totalSectors);

            StringBuilder report = new StringBuilder("ДИАГНОСТИКА UDIF / ROOTFS\n");
            report.append("Файл: ").append(file.getName()).append('\n')
                .append("Размер: ").append(length).append(" байт\n")
                .append("Koly trailer: OK\n")
                .append("Версия UDIF: ").append(version).append('\n')
                .append("Data fork: offset=").append(dataForkOffset)
                .append(", size=").append(dataForkLength).append(" байт\n")
                .append("XML plist: offset=").append(xmlOffset)
                .append(", size=").append(xmlLength).append(" байт\n")
                .append("Виртуальный диск: ").append(totalSectors)
                .append(" секторов / ").append(totalSectors * 512).append(" байт\n")
                .append("BLKX-разделов найдено: ").append(partitions.size()).append("\n");

            if (partitions.isEmpty()) {
                report.append("В XML не найдены BLKX-таблицы.\n");
            } else {
                for (int i = 0; i < partitions.size(); i++) {
                    Partition p = partitions.get(i);
                    report.append("\nРаздел ").append(i + 1).append(": ").append(p.name).append('\n')
                        .append("  Первый сектор: ").append(p.firstSector).append('\n')
                        .append("  Секторов: ").append(p.sectorCount).append('\n')
                        .append("  Записей блоков: ").append(p.runCount).append('\n')
                        .append("  RAW: ").append(p.rawRuns)
                        .append(", ZERO: ").append(p.zeroRuns)
                        .append(", сжатых/прочих: ").append(p.compressedRuns).append('\n')
                        .append("  Проверка BLKX: ").append(p.valid ? "OK" : "ОШИБКА: " + p.error).append('\n');
                }
            }
            report.append("\nHFS+ пока не проверен: следующий шаг прочитает нужные блоки раздела и найдёт заголовок H+/HX.");
            return report.toString();
        }
    }

    private static List<Partition> parsePartitions(byte[] xml, long dataForkLength,
                                                    long totalSectors) throws Exception {
        List<Partition> result = new ArrayList<>();
        XmlPullParser parser = Xml.newPullParser();
        parser.setFeature(XmlPullParser.FEATURE_PROCESS_DOCDECL, false);
        parser.setInput(new ByteArrayInputStream(xml), StandardCharsets.UTF_8.name());

        boolean waitingForBlkxArray = false;
        boolean inBlkxArray = false;
        int arrayDepth = -1;
        int dictDepth = -1;
        String pendingKey = null;
        String partitionName = null;
        String encodedData = null;

        int event = parser.getEventType();
        while (event != XmlPullParser.END_DOCUMENT) {
            if (event == XmlPullParser.START_TAG) {
                String tag = parser.getName();
                if ("key".equals(tag)) {
                    String key = parser.nextText();
                    if ("blkx".equals(key)) {
                        waitingForBlkxArray = true;
                        pendingKey = null;
                    } else if (dictDepth >= 0) {
                        pendingKey = key;
                    }
                } else if ("array".equals(tag) && waitingForBlkxArray) {
                    inBlkxArray = true;
                    arrayDepth = parser.getDepth();
                    waitingForBlkxArray = false;
                } else if (inBlkxArray && "dict".equals(tag) &&
                           parser.getDepth() == arrayDepth + 1) {
                    dictDepth = parser.getDepth();
                    pendingKey = null;
                    partitionName = null;
                    encodedData = null;
                } else if (dictDepth >= 0 && parser.getDepth() == dictDepth + 1) {
                    if ("string".equals(tag) && "Name".equals(pendingKey)) {
                        partitionName = parser.nextText();
                        pendingKey = null;
                    } else if ("data".equals(tag) && "Data".equals(pendingKey)) {
                        encodedData = parser.nextText();
                        pendingKey = null;
                    } else if (("integer".equals(tag) || "string".equals(tag)) &&
                               pendingKey != null) {
                        parser.nextText();
                        pendingKey = null;
                    }
                }
            } else if (event == XmlPullParser.END_TAG) {
                if ("dict".equals(parser.getName()) && dictDepth == parser.getDepth()) {
                    if (encodedData != null) {
                        try {
                            byte[] mish = Base64.decode(encodedData, Base64.DEFAULT);
                            result.add(parseMish(mish, partitionName, dataForkLength, totalSectors));
                        } catch (IllegalArgumentException e) {
                            Partition bad = new Partition();
                            bad.name = partitionName == null ? "unnamed" : partitionName;
                            bad.error = "BLKX Data не является корректным Base64";
                            result.add(bad);
                        }
                    }
                    dictDepth = -1;
                    pendingKey = null;
                    partitionName = null;
                    encodedData = null;
                } else if ("array".equals(parser.getName()) && inBlkxArray &&
                           parser.getDepth() == arrayDepth) {
                    inBlkxArray = false;
                    arrayDepth = -1;
                }
            }
            event = parser.next();
        }
        return result;
    }

    private static Partition parseMish(byte[] data, String name, long dataForkLength,
                                       long totalSectors) {
        Partition p = new Partition();
        p.name = name == null || name.isEmpty() ? "unnamed" : name;
        if (data.length < MISH_HEADER_SIZE || !ascii(data, 0, "mish")) {
            p.error = "сигнатура mish отсутствует или заголовок обрезан";
            return p;
        }

        p.firstSector = u64(data, 8);
        p.sectorCount = u64(data, 16);
        long dataStart = u64(data, 24);
        long count = u32(data, 200);
        if (p.firstSector < 0 || p.sectorCount < 0 || dataStart < 0 ||
            p.firstSector > totalSectors || p.sectorCount > totalSectors - p.firstSector) {
            p.error = "диапазон раздела выходит за виртуальный диск";
            return p;
        }
        if (count > 100000 || MISH_HEADER_SIZE + count * MISH_RUN_SIZE > data.length) {
            p.error = "таблица run-записей выходит за границы BLKX";
            return p;
        }

        p.runCount = (int) count;
        for (int i = 0; i < p.runCount; i++) {
            int off = MISH_HEADER_SIZE + i * MISH_RUN_SIZE;
            long type = u32(data, off);
            long sectorStart = u64(data, off + 8);
            long sectors = u64(data, off + 16);
            long compressedOffset = u64(data, off + 24);
            long compressedLength = u64(data, off + 32);

            if (sectorStart < 0 || sectors < 0 || compressedOffset < 0 || compressedLength < 0 ||
                sectorStart > Long.MAX_VALUE - sectors) {
                p.error = "переполнение диапазона в run-записи " + i;
                return p;
            }
            if (type == 0xFFFFFFFFL) break;
            if (type == 0x7FFFFFFEL) continue;
            if (sectorStart > p.sectorCount || sectors > p.sectorCount - sectorStart) {
                p.error = "run-запись " + i + " выходит за границы раздела";
                return p;
            }
            if (type != 0 && type != 2) {
                if (dataStart > Long.MAX_VALUE - compressedOffset ||
                    !range(dataStart + compressedOffset, compressedLength, dataForkLength)) {
                    p.error = "данные run-записи " + i + " выходят за границы data fork";
                    return p;
                }
            }

            if (type == 0 || type == 2) {
                p.zeroRuns++;
            } else if (type == 1) {
                if (sectors > Long.MAX_VALUE / 512 || compressedLength != sectors * 512) {
                    p.error = "RAW run " + i + " имеет несогласованный размер";
                    return p;
                }
                p.rawRuns++;
            } else if (type == 0x80000004L || type == 0x80000005L ||
                       type == 0x80000006L || type == 0x80000007L ||
                       type == 0x80000008L) {
                p.compressedRuns++;
            } else {
                p.error = "неизвестный тип BLKX run " + String.format(java.util.Locale.US, "0x%08X", type);
                return p;
            }
        }
        p.valid = true;
        return p;
    }

    private static boolean range(long offset, long size, long limit) {
        return offset >= 0 && size >= 0 && offset <= limit && size <= limit - offset;
    }

    private static boolean ascii(byte[] bytes, int offset, String value) {
        if (offset < 0 || offset > bytes.length - value.length()) return false;
        for (int i = 0; i < value.length(); i++)
            if ((bytes[offset + i] & 255) != value.charAt(i)) return false;
        return true;
    }

    private static long u32(byte[] b, int p) {
        return ((long) (b[p] & 255) << 24) | ((long) (b[p + 1] & 255) << 16) |
            ((long) (b[p + 2] & 255) << 8) | (long) (b[p + 3] & 255);
    }

    private static long u64(byte[] b, int p) {
        long hi = u32(b, p);
        long lo = u32(b, p + 4);
        if ((hi & 0x80000000L) != 0) return -1;
        return (hi << 32) | lo;
    }
}
