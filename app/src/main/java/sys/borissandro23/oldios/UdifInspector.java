package sys.borissandro23.oldios;

import android.util.Base64;
import android.util.Xml;

import org.xmlpull.v1.XmlPullParser;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Map;
import java.util.TreeMap;
import java.util.List;
import java.io.ByteArrayOutputStream;
import java.util.zip.InflaterInputStream;

/** Read-only parser for the UDIF koly trailer and XML/BLKX partition map. */
public final class UdifInspector {
    private static final long KOLY_SIZE = 512;
    private static final int XML_LIMIT = 16 * 1024 * 1024;
    private static final int MISH_HEADER_SIZE = 204;
    private static final int MISH_RUN_SIZE = 40;

    private UdifInspector() {}

    private static final class Run {
        long type, sectorStart, sectors, compressedOffset, compressedLength;
    }

    private static final class Partition {
        long dataStart;
        final List<Run> runs = new ArrayList<>();
        String name = "unnamed";
        long firstSector;
        long sectorCount;
        int runCount;
        int rawRuns;
        int zeroRuns;
        int compressedRuns;
        final Map<Long, Integer> runTypeCounts = new TreeMap<>();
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
                        .append(", сжатых/прочих: ").append(p.compressedRuns).append('\n');
                    if (!p.runTypeCounts.isEmpty()) {
                        report.append("  Типы run: ");
                        boolean firstType = true;
                        for (Map.Entry<Long, Integer> entry : p.runTypeCounts.entrySet()) {
                            if (!firstType) report.append(", ");
                            firstType = false;
                            report.append(String.format(java.util.Locale.US, "0x%08X", entry.getKey()))
                                .append(" x ").append(entry.getValue());
                        }
                        report.append('\n');
                    }
                    report.append("  Проверка BLKX: ").append(p.valid ? "OK" : "ОШИБКА: " + p.error).append('\n');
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
        p.dataStart = dataStart;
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

            p.runTypeCounts.put(type, p.runTypeCounts.containsKey(type) ? p.runTypeCounts.get(type) + 1 : 1);
            Run run = new Run();
            run.type = type; run.sectorStart = sectorStart; run.sectors = sectors;
            run.compressedOffset = compressedOffset; run.compressedLength = compressedLength;
            p.runs.add(run);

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


    /** Reads the HFSX volume header at partition-relative byte offset 1024. */
    public static String inspectHfsx(File file) throws Exception {
        if (file == null || !file.isFile()) throw new Exception("Расшифрованный DMG не найден.");
        long length = file.length();
        try (RandomAccessFile in = new RandomAccessFile(file, "r")) {
            if (length < KOLY_SIZE) throw new Exception("Файл короче UDIF trailer.");
            in.seek(length - KOLY_SIZE);
            byte[] trailer = new byte[512];
            in.readFully(trailer);
            if (!ascii(trailer, 0, "koly")) throw new Exception("Сигнатура koly отсутствует.");
            long dataForkLength = u64(trailer, 32);
            long xmlOffset = u64(trailer, 216);
            long xmlLength = u64(trailer, 224);
            long totalSectors = u64(trailer, 492);
            if (xmlLength <= 0 || xmlLength > XML_LIMIT ||
                !range(xmlOffset, xmlLength, length - KOLY_SIZE))
                throw new Exception("Некорректный диапазон XML plist.");
            byte[] xml = new byte[(int) xmlLength];
            in.seek(xmlOffset);
            in.readFully(xml);
            List<Partition> partitions = parsePartitions(xml, dataForkLength, totalSectors);
            Partition hfsx = null;
            for (Partition p : partitions) {
                if (p.name != null && p.name.toLowerCase(java.util.Locale.US).contains("apple_hfsx")) {
                    hfsx = p; break;
                }
            }
            if (hfsx == null) throw new Exception("Раздел Apple_HFSX не найден.");
            if (!hfsx.valid) throw new Exception("Таблица BLKX раздела повреждена: " + hfsx.error);
            Run target = null;
            for (Run run : hfsx.runs) {
                if (run.sectorStart <= 2 && run.sectors > 2 - run.sectorStart) {
                    target = run; break;
                }
            }
            if (target == null) throw new Exception("BLKX не описывает сектор 2 с заголовком HFSX.");
            byte[] headerSector = new byte[512];
            if (target.type == 0 || target.type == 2) {
                // Sparse/unused run is logically zero-filled.
            } else if (target.type == 1) {
                long absolute = hfsx.dataStart + target.compressedOffset +
                    (2 - target.sectorStart) * 512L;
                in.seek(absolute);
                in.readFully(headerSector);
            } else if (target.type == 0x80000005L) {
                if (target.compressedLength > 32L * 1024 * 1024 ||
                    target.sectors > 32L * 1024 * 1024 / 512)
                    throw new Exception("ZLIB run превышает безопасный лимит 32 МБ.");
                byte[] compressed = new byte[(int) target.compressedLength];
                long absolute = hfsx.dataStart + target.compressedOffset;
                if (!range(absolute, compressed.length, dataForkLength))
                    throw new Exception("Сжатый блок выходит за границы data fork.");
                in.seek(absolute);
                in.readFully(compressed);
                int expected = (int) (target.sectors * 512L);
                byte[] expanded;
                try (InflaterInputStream inflater = new InflaterInputStream(new ByteArrayInputStream(compressed));
                     ByteArrayOutputStream out = new ByteArrayOutputStream(expected)) {
                    byte[] buffer = new byte[8192]; int n; int total = 0;
                    while ((n = inflater.read(buffer)) != -1) {
                        total += n;
                        if (total > expected) throw new Exception("ZLIB распаковал больше ожидаемого размера.");
                        out.write(buffer, 0, n);
                    }
                    if (total != expected) throw new Exception("ZLIB размер не совпал: " + total + " вместо " + expected);
                    expanded = out.toByteArray();
                }
                int offset = (int) ((2 - target.sectorStart) * 512L);
                System.arraycopy(expanded, offset, headerSector, 0, 512);
            } else {
                throw new Exception("Сектор заголовка находится в сжатом run типа " +
                    String.format(java.util.Locale.US, "0x%08X", target.type) +
                    ". Пока реализована распаковка ZLIB (0x80000005); этот тип требует отдельного декодера.");
            }

            String magic = new String(headerSector, 0, 2, StandardCharsets.US_ASCII);
            StringBuilder report = new StringBuilder("ПРОВЕРКА HFSX / HFS+\\n");
            report.append("Раздел: ").append(hfsx.name).append("\\n")
                .append("Начало раздела: сектор ").append(hfsx.firstSector).append("\\n")
                .append("Заголовок: смещение 1024 байта (сектор 2)\\n")
                .append("BLKX run: тип ").append(String.format(java.util.Locale.US, "0x%08X", target.type))
                .append(", секторов ").append(target.sectors).append("\\n")
                .append("Сигнатура: ").append(magic).append("\\n");
            if (!"HX".equals(magic) && !"H+".equals(magic)) {
                report.append("Результат: сигнатура HFSX/HFS+ не распознана.");
                return report.toString();
            }
            int version = u16(headerSector, 2);
            long attributes = u32(headerSector, 4);
            long fileCount = u32(headerSector, 32);
            long folderCount = u32(headerSector, 36);
            long blockSize = u32(headerSector, 40);
            long totalBlocks = u32(headerSector, 44);
            long freeBlocks = u32(headerSector, 48);
            report.append("Версия тома: ").append(version).append("\\n")
                .append("Атрибуты: 0x").append(String.format(java.util.Locale.US, "%08X", attributes)).append("\\n")
                .append("Файлов: ").append(fileCount).append("\\n")
                .append("Папок: ").append(folderCount).append("\\n")
                .append("Размер allocation-блока: ").append(blockSize).append(" байт\\n")
                .append("Всего allocation-блоков: ").append(totalBlocks).append("\\n")
                .append("Свободно allocation-блоков: ").append(freeBlocks).append("\\n")
                .append("Проверка заголовка: ").append(blockSize > 0 && totalBlocks > 0 && freeBlocks <= totalBlocks ? "OK" : "ОШИБКА параметров");
            return report.toString();
        }
    }


    /** Validates the HFSX Catalog file fork and its B-tree header node. */
    public static String inspectCatalogBtree(File file) throws Exception {
        if (file == null || !file.isFile()) throw new Exception("Расшифрованный DMG не найден.");
        try (RandomAccessFile in = new RandomAccessFile(file, "r")) {
            long length = file.length();
            if (length < KOLY_SIZE) throw new Exception("Файл короче UDIF trailer.");
            in.seek(length - KOLY_SIZE);
            byte[] trailer = new byte[512];
            in.readFully(trailer);
            if (!ascii(trailer, 0, "koly")) throw new Exception("Сигнатура koly отсутствует.");
            long dataForkLength = u64(trailer, 32);
            long xmlOffset = u64(trailer, 216);
            long xmlLength = u64(trailer, 224);
            long totalSectors = u64(trailer, 492);
            if (xmlLength <= 0 || xmlLength > XML_LIMIT ||
                !range(xmlOffset, xmlLength, length - KOLY_SIZE))
                throw new Exception("Некорректный диапазон XML plist.");
            byte[] xml = new byte[(int) xmlLength];
            in.seek(xmlOffset);
            in.readFully(xml);
            Partition volume = null;
            for (Partition p : parsePartitions(xml, dataForkLength, totalSectors)) {
                if (p.name != null && p.name.toLowerCase(java.util.Locale.US).contains("apple_hfsx")) {
                    volume = p; break;
                }
            }
            if (volume == null) throw new Exception("Раздел Apple_HFSX не найден.");
            if (!volume.valid) throw new Exception("BLKX повреждён: " + volume.error);

            byte[] vh = readVolumeRange(in, volume, dataForkLength, 1024, 512);
            String magic = new String(vh, 0, 2, StandardCharsets.US_ASCII);
            if (!"HX".equals(magic) && !"H+".equals(magic))
                throw new Exception("Сигнатура тома не HFSX/HFS+: " + magic);
            long blockSize = u32(vh, 40);
            long totalBlocks = u32(vh, 44);
            if (blockSize < 512 || blockSize > 1024 * 1024 ||
                totalBlocks == 0 || blockSize > Long.MAX_VALUE / totalBlocks)
                throw new Exception("Параметры allocation-блоков тома некорректны.");

            // HFS+ Volume Header: CatalogFile fork data starts at byte 272.
            int forkOff = 272;
            long logicalSize = u64(vh, forkOff);
            long forkTotalBlocks = u32(vh, forkOff + 8);
            if (logicalSize < 512 || logicalSize > 64L * 1024 * 1024)
                throw new Exception("Размер Catalog fork вне поддерживаемого диапазона: " + logicalSize);
            if (forkTotalBlocks == 0)
                throw new Exception("Catalog fork не содержит allocation-блоков.");

            List<long[]> extents = new ArrayList<>();
            long coveredBlocks = 0;
            for (int i = 0; i < 8; i++) {
                long start = u32(vh, forkOff + 16 + i * 8);
                long count = u32(vh, forkOff + 20 + i * 8);
                if (start == 0 && count == 0) continue;
                if (start == 0 || count == 0 || start > totalBlocks || count > totalBlocks - start)
                    throw new Exception("Catalog fork содержит некорректный extent №" + (i + 1));
                extents.add(new long[]{start, count});
                coveredBlocks += count;
            }
            long requiredBlocks = (logicalSize + blockSize - 1) / blockSize;
            if (coveredBlocks < requiredBlocks)
                throw new Exception("Первые extents Catalog fork покрывают " + coveredBlocks +
                    " из " + requiredBlocks + " нужных блоков. Нужна поддержка Catalog Extents Overflow.");

            byte[] catalog = new byte[(int) logicalSize];
            long logicalOffset = 0;
            for (long[] extent : extents) {
                if (logicalOffset >= logicalSize) break;
                long bytes = extent[1] * blockSize;
                int count = (int) Math.min(bytes, logicalSize - logicalOffset);
                byte[] part = readVolumeRange(in, volume, dataForkLength,
                    extent[0] * blockSize, count);
                System.arraycopy(part, 0, catalog, (int) logicalOffset, count);
                logicalOffset += count;
            }
            if (logicalOffset < logicalSize)
                throw new Exception("Не удалось прочитать весь Catalog fork.");

            if (catalog.length < 512 || catalog[8] != 1)
                throw new Exception("Первый узел Catalog B-tree не является header node.");
            int treeDepth = u16(catalog, 14);
            long rootNode = u32(catalog, 16);
            long leafRecords = u32(catalog, 20);
            long firstLeaf = u32(catalog, 24);
            long lastLeaf = u32(catalog, 28);
            int nodeSize = u16(catalog, 32);
            int maxKeyLength = u16(catalog, 34);
            long totalNodes = u32(catalog, 36);
            long freeNodes = u32(catalog, 40);
            int headerRecords = u16(catalog, 10);
            if (nodeSize < 512 || (nodeSize & 1) != 0 || nodeSize > catalog.length)
                throw new Exception("Размер узла B-tree некорректен: " + nodeSize);
            if (totalNodes == 0 || totalNodes > catalog.length / nodeSize ||
                rootNode >= totalNodes || firstLeaf >= totalNodes || lastLeaf >= totalNodes ||
                freeNodes > totalNodes || (treeDepth == 0 && rootNode != 0) ||
                (treeDepth > 0 && rootNode == 0))
                throw new Exception("Геометрия Catalog B-tree содержит недопустимые значения.");

            StringBuilder report = new StringBuilder("ПРОВЕРКА CATALOG B-TREE\n");
            report.append("Раздел: ").append(volume.name).append('\n')
                .append("Сигнатура тома: ").append(magic).append('\n')
                .append("Catalog fork: ").append(logicalSize).append(" байт\n")
                .append("Allocation-блоков Catalog fork: ").append(forkTotalBlocks).append('\n')
                .append("Extents из заголовка: ").append(extents.size()).append('\n')
                .append("Покрытие extents: ").append(coveredBlocks).append(" / ")
                .append(requiredBlocks).append(" блоков\n")
                .append("Тип узла 0: header node (OK)\n")
                .append("Записей в header node: ").append(headerRecords).append('\n')
                .append("Глубина дерева: ").append(treeDepth).append('\n')
                .append("Корневой узел: ").append(rootNode).append('\n')
                .append("Первый leaf: ").append(firstLeaf).append('\n')
                .append("Последний leaf: ").append(lastLeaf).append('\n')
                .append("Размер узла: ").append(nodeSize).append(" байт\n")
                .append("Максимальная длина ключа: ").append(maxKeyLength).append('\n')
                .append("Всего узлов: ").append(totalNodes).append('\n')
                .append("Свободных узлов: ").append(freeNodes).append('\n')
                .append("Записей в листьях (header): ").append(leafRecords).append('\n')
                .append("Проверка Catalog B-tree: OK");
            return report.toString();
        }
    }


    /** Walks the Catalog B-tree leaf chain and validates node links and record tables. */
    public static String inspectCatalogLeaves(File file) throws Exception {
        if (file == null || !file.isFile()) throw new Exception("Расшифрованный DMG не найден.");
        try (RandomAccessFile in = new RandomAccessFile(file, "r")) {
            long length = file.length();
            if (length < KOLY_SIZE) throw new Exception("Файл короче UDIF trailer.");
            in.seek(length - KOLY_SIZE);
            byte[] trailer = new byte[512];
            in.readFully(trailer);
            if (!ascii(trailer, 0, "koly")) throw new Exception("Сигнатура koly отсутствует.");
            long dataForkLength = u64(trailer, 32);
            long xmlOffset = u64(trailer, 216);
            long xmlLength = u64(trailer, 224);
            long totalSectors = u64(trailer, 492);
            if (xmlLength <= 0 || xmlLength > XML_LIMIT ||
                !range(xmlOffset, xmlLength, length - KOLY_SIZE))
                throw new Exception("Некорректный диапазон XML plist.");
            byte[] xml = new byte[(int) xmlLength];
            in.seek(xmlOffset);
            in.readFully(xml);

            Partition volume = null;
            for (Partition p : parsePartitions(xml, dataForkLength, totalSectors)) {
                if (p.name != null && p.name.toLowerCase(java.util.Locale.US).contains("apple_hfsx")) {
                    volume = p; break;
                }
            }
            if (volume == null) throw new Exception("Раздел Apple_HFSX не найден.");
            if (!volume.valid) throw new Exception("BLKX повреждён: " + volume.error);

            byte[] vh = readVolumeRange(in, volume, dataForkLength, 1024, 512);
            String magic = new String(vh, 0, 2, StandardCharsets.US_ASCII);
            if (!"HX".equals(magic) && !"H+".equals(magic))
                throw new Exception("Сигнатура тома не HFSX/HFS+: " + magic);
            long allocationBlockSize = u32(vh, 40);
            long totalAllocationBlocks = u32(vh, 44);
            int forkOff = 272;
            long logicalSize = u64(vh, forkOff);
            long forkBlocks = u32(vh, forkOff + 8);
            if (allocationBlockSize < 512 || allocationBlockSize > 1024 * 1024 ||
                totalAllocationBlocks == 0 || logicalSize < 512 ||
                logicalSize > 64L * 1024 * 1024 || forkBlocks == 0)
                throw new Exception("Параметры Catalog fork или тома некорректны.");

            List<long[]> extents = new ArrayList<>();
            long coveredBlocks = 0;
            for (int i = 0; i < 8; i++) {
                long start = u32(vh, forkOff + 16 + i * 8);
                long count = u32(vh, forkOff + 20 + i * 8);
                if (start == 0 && count == 0) continue;
                if (start == 0 || count == 0 || start > totalAllocationBlocks ||
                    count > totalAllocationBlocks - start)
                    throw new Exception("Catalog fork содержит некорректный extent №" + (i + 1));
                extents.add(new long[]{start, count});
                coveredBlocks += count;
            }
            long requiredBlocks = (logicalSize + allocationBlockSize - 1) / allocationBlockSize;
            if (coveredBlocks < requiredBlocks)
                throw new Exception("Extents Catalog fork покрывают " + coveredBlocks + " из " +
                    requiredBlocks + " блоков. Нужен Extents Overflow.");

            byte[] catalog = new byte[(int) logicalSize];
            long logicalOffset = 0;
            for (long[] extent : extents) {
                if (logicalOffset >= logicalSize) break;
                long bytes = extent[1] * allocationBlockSize;
                int count = (int) Math.min(bytes, logicalSize - logicalOffset);
                byte[] part = readVolumeRange(in, volume, dataForkLength,
                    extent[0] * allocationBlockSize, count);
                System.arraycopy(part, 0, catalog, (int) logicalOffset, count);
                logicalOffset += count;
            }
            if (logicalOffset < logicalSize) throw new Exception("Catalog fork прочитан не полностью.");

            int nodeSize = u16(catalog, 32);
            long totalNodes = u32(catalog, 36);
            long firstLeaf = u32(catalog, 24);
            long lastLeaf = u32(catalog, 28);
            long declaredLeafRecords = u32(catalog, 20);
            if (nodeSize < 512 || (nodeSize & 1) != 0 ||
                totalNodes == 0 || totalNodes > catalog.length / nodeSize ||
                firstLeaf == 0 || lastLeaf == 0 || firstLeaf >= totalNodes || lastLeaf >= totalNodes)
                throw new Exception("Геометрия B-tree не подходит для чтения leaf-узлов.");

            boolean[] visited = new boolean[(int) totalNodes];
            long current = firstLeaf;
            long previous = 0;
            long visitedCount = 0;
            long countedRecords = 0;
            long firstLeafBackward = -1;
            long lastLeafForward = -1;
            String chainError = "";
            boolean chainTerminatedAtLast = false;
            while (current != 0) {
                if (current >= totalNodes) {
                    chainError = "Ссылка ведёт за пределы B-tree: " + current;
                    break;
                }
                if (visited[(int) current]) {
                    chainError = "Обнаружен цикл в цепочке leaf-узлов на узле " + current;
                    break;
                }
                if (++visitedCount > totalNodes) {
                    chainError = "Превышено число узлов B-tree.";
                    break;
                }
                visited[(int) current] = true;
                long nodeOffset = current * (long) nodeSize;
                if (!range(nodeOffset, nodeSize, catalog.length)) {
                    chainError = "Leaf-узел " + current + " выходит за границы Catalog fork.";
                    break;
                }
                int base = (int) nodeOffset;
                long forward = u32(catalog, base);
                long backward = u32(catalog, base + 4);
                int kind = catalog[base + 8] & 255;
                int height = catalog[base + 9] & 255;
                int records = u16(catalog, base + 10);
                if (visitedCount == 1) firstLeafBackward = backward;
                lastLeafForward = forward;
                if (kind != 0xFF) {
                    chainError = "Узел " + current + " имеет тип 0x" +
                        String.format(java.util.Locale.US, "%02X", kind) + ", ожидался leaf (0xFF).";
                    break;
                }
                if (height != 1) {
                    chainError = "Leaf-узел " + current + " имеет высоту " + height + ", ожидалась 1.";
                    break;
                }
                if (backward != previous) {
                    chainError = "Неверная backward-ссылка у узла " + current +
                        ": " + backward + ", ожидалась " + previous + ".";
                    break;
                }
                int tableStart = nodeSize - 2 * (records + 1);
                if (records > (nodeSize - 14) / 2 || tableStart < 14) {
                    chainError = "Таблица смещений записей повреждена в узле " + current;
                    break;
                }
                int priorOffset = 14;
                for (int ri = 0; ri < records; ri++) {
                    int recordOffset = u16(catalog, base + nodeSize - 2 * (ri + 1));
                    if (recordOffset < 14 || recordOffset >= tableStart ||
                        recordOffset < priorOffset) {
                        chainError = "Некорректное смещение записи " + ri + " в leaf-узле " + current;
                        break;
                    }
                    priorOffset = recordOffset;
                }
                if (!chainError.isEmpty()) break;
                countedRecords += records;
                if (forward == 0) {
                    if (current != lastLeaf) {
                        chainError = "Цепочка завершилась на узле " + current +
                            ", но header указывает последний leaf " + lastLeaf + ".";
                    } else {
                        chainTerminatedAtLast = true;
                    }
                    break;
                }
                if (forward >= totalNodes) {
                    chainError = "Forward-ссылка узла " + current + " выходит за пределы B-tree.";
                    break;
                }
                previous = current;
                current = forward;
            }
            boolean reachedLast = chainError.isEmpty() && chainTerminatedAtLast && visitedCount > 0;
            StringBuilder report = new StringBuilder("ПРОВЕРКА CATALOG LEAF-ЦЕПОЧКИ\\n");
            report.append("Размер Catalog fork: ").append(logicalSize).append(" байт\\n")
                .append("Размер узла: ").append(nodeSize).append(" байт\\n")
                .append("Первый leaf из header: ").append(firstLeaf).append("\\n")
                .append("Последний leaf из header: ").append(lastLeaf).append("\\n")
                .append("Прочитано leaf-узлов: ").append(visitedCount).append("\\n")
                .append("Записей в прочитанных листьях: ").append(countedRecords).append("\\n")
                .append("Записей по header: ").append(declaredLeafRecords).append("\\n")
                .append("Backward-ссылка первого leaf: ").append(firstLeafBackward).append("\\n")
                .append("Forward-ссылка последнего прочитанного leaf: ").append(lastLeafForward).append("\\n")
                .append("Цепочка дошла до последнего leaf: ").append(reachedLast ? "ДА" : "НЕТ").append("\\n");
            if (chainError.isEmpty() && reachedLast && countedRecords == declaredLeafRecords) {
                report.append("Проверка leaf-цепочки: OK");
            } else {
                report.append("Проверка leaf-цепочки: ОШИБКА\\n");
                if (!chainError.isEmpty()) report.append("Причина: ").append(chainError);
                else if (!reachedLast) report.append("Причина: цепочка не завершилась на ожидаемом последнем узле.");
                else report.append("Причина: число записей не совпало с header.");
            }
            return report.toString();
        }
    }


    /** Parses Catalog B-tree leaf records into HFS+ folders, files and thread entries. */
    public static String inspectCatalogRecords(File file) throws Exception {
        if (file == null || !file.isFile()) throw new Exception("Расшифрованный DMG не найден.");
        try (RandomAccessFile in = new RandomAccessFile(file, "r")) {
            long length = file.length();
            if (length < KOLY_SIZE) throw new Exception("Файл короче UDIF trailer.");
            in.seek(length - KOLY_SIZE);
            byte[] trailer = new byte[512];
            in.readFully(trailer);
            if (!ascii(trailer, 0, "koly")) throw new Exception("Сигнатура koly отсутствует.");
            long dataForkLength = u64(trailer, 32);
            long xmlOffset = u64(trailer, 216);
            long xmlLength = u64(trailer, 224);
            long totalSectors = u64(trailer, 492);
            if (xmlLength <= 0 || xmlLength > XML_LIMIT ||
                !range(xmlOffset, xmlLength, length - KOLY_SIZE))
                throw new Exception("Некорректный диапазон XML plist.");
            byte[] xml = new byte[(int) xmlLength];
            in.seek(xmlOffset);
            in.readFully(xml);

            Partition volume = null;
            for (Partition p : parsePartitions(xml, dataForkLength, totalSectors)) {
                if (p.name != null && p.name.toLowerCase(java.util.Locale.US).contains("apple_hfsx")) {
                    volume = p; break;
                }
            }
            if (volume == null) throw new Exception("Раздел Apple_HFSX не найден.");
            if (!volume.valid) throw new Exception("BLKX повреждён: " + volume.error);

            byte[] vh = readVolumeRange(in, volume, dataForkLength, 1024, 512);
            String magic = new String(vh, 0, 2, StandardCharsets.US_ASCII);
            if (!"HX".equals(magic) && !"H+".equals(magic))
                throw new Exception("Сигнатура тома не HFSX/HFS+: " + magic);
            long allocationBlockSize = u32(vh, 40);
            long totalAllocationBlocks = u32(vh, 44);
            int forkOff = 272;
            long logicalSize = u64(vh, forkOff);
            long forkBlocks = u32(vh, forkOff + 8);
            if (allocationBlockSize < 512 || allocationBlockSize > 1024 * 1024 ||
                totalAllocationBlocks == 0 || logicalSize < 512 ||
                logicalSize > 64L * 1024 * 1024 || forkBlocks == 0)
                throw new Exception("Параметры Catalog fork или тома некорректны.");

            List<long[]> extents = new ArrayList<>();
            long coveredBlocks = 0;
            for (int i = 0; i < 8; i++) {
                long start = u32(vh, forkOff + 16 + i * 8);
                long count = u32(vh, forkOff + 20 + i * 8);
                if (start == 0 && count == 0) continue;
                if (start == 0 || count == 0 || start > totalAllocationBlocks ||
                    count > totalAllocationBlocks - start)
                    throw new Exception("Catalog fork содержит некорректный extent №" + (i + 1));
                extents.add(new long[]{start, count});
                coveredBlocks += count;
            }
            long requiredBlocks = (logicalSize + allocationBlockSize - 1) / allocationBlockSize;
            if (coveredBlocks < requiredBlocks)
                throw new Exception("Extents Catalog fork покрывают " + coveredBlocks + " из " +
                    requiredBlocks + " блоков. Нужен Extents Overflow.");

            byte[] catalog = new byte[(int) logicalSize];
            long logicalOffset = 0;
            for (long[] extent : extents) {
                if (logicalOffset >= logicalSize) break;
                long bytes = extent[1] * allocationBlockSize;
                int count = (int) Math.min(bytes, logicalSize - logicalOffset);
                byte[] part = readVolumeRange(in, volume, dataForkLength,
                    extent[0] * allocationBlockSize, count);
                System.arraycopy(part, 0, catalog, (int) logicalOffset, count);
                logicalOffset += count;
            }
            if (logicalOffset < logicalSize) throw new Exception("Catalog fork прочитан не полностью.");

            int nodeSize = u16(catalog, 32);
            long totalNodes = u32(catalog, 36);
            long firstLeaf = u32(catalog, 24);
            long lastLeaf = u32(catalog, 28);
            long expectedRecords = u32(catalog, 20);
            if (nodeSize < 512 || (nodeSize & 1) != 0 ||
                totalNodes == 0 || totalNodes > catalog.length / nodeSize ||
                firstLeaf == 0 || lastLeaf == 0 || firstLeaf >= totalNodes || lastLeaf >= totalNodes)
                throw new Exception("Геометрия Catalog B-tree некорректна.");

            long folderCount = 0, fileCount = 0, folderThreadCount = 0, fileThreadCount = 0;
            long unknownCount = 0, parsedCount = 0, malformedCount = 0;
            long privateDataFolderId = -1, privateDataValence = -1;
            long current = firstLeaf, previous = 0;
            boolean[] visited = new boolean[(int) totalNodes];
            List<String> samples = new ArrayList<>();
            String parseError = "";
            while (current != 0) {
                if (current >= totalNodes || visited[(int) current])
                    throw new Exception("Повреждена leaf-цепочка при чтении записей, узел " + current);
                visited[(int) current] = true;
                int base = (int) (current * (long) nodeSize);
                if (!range(base, nodeSize, catalog.length))
                    throw new Exception("Leaf-узел выходит за границы Catalog fork.");
                long forward = u32(catalog, base);
                long backward = u32(catalog, base + 4);
                int kind = catalog[base + 8] & 255;
                int height = catalog[base + 9] & 255;
                int records = u16(catalog, base + 10);
                if (kind != 0xFF || height != 1 || backward != previous)
                    throw new Exception("Неверный дескриптор leaf-узла " + current + ".");
                int tableStart = nodeSize - 2 * (records + 1);
                if (records > (nodeSize - 14) / 2 || tableStart < 14)
                    throw new Exception("Таблица смещений повреждена в узле " + current + ".");

                for (int ri = 0; ri < records; ri++) {
                    int recStart = u16(catalog, base + nodeSize - 2 * (ri + 1));
                    int recEnd = (ri + 1 < records)
                        ? u16(catalog, base + nodeSize - 2 * (ri + 2)) : tableStart;
                    if (recStart < 14 || recEnd <= recStart || recEnd > tableStart) {
                        malformedCount++;
                        parseError = "Некорректные границы записи в leaf " + current + ", индекс " + ri;
                        break;
                    }
                    int keyLength = u16(catalog, base + recStart);
                    int keyStart = recStart + 2;
                    if (keyLength < 6 || keyLength > recEnd - keyStart) {
                        malformedCount++;
                        parseError = "Некорректная длина Catalog key в leaf " + current + ", индекс " + ri;
                        break;
                    }
                    long parentId = u32(catalog, base + keyStart);
                    int nameLength = u16(catalog, base + keyStart + 4);
                    long requiredKeyLength = 6L + nameLength * 2L;
                    if (requiredKeyLength > keyLength) {
                        malformedCount++;
                        parseError = "Имя Catalog key выходит за границы ключа в leaf " + current;
                        break;
                    }
                    String name = new String(catalog, base + keyStart + 6,
                        nameLength * 2, StandardCharsets.UTF_16BE);
                    int dataStart = keyStart + keyLength;
                    if ((dataStart & 1) != 0) dataStart++;
                    if (dataStart + 2 > recEnd) {
                        malformedCount++;
                        parseError = "Отсутствует recordType в leaf " + current;
                        break;
                    }
                    int recordType = u16(catalog, base + dataStart);
                    int payloadLength = recEnd - dataStart;
                    if (recordType == 1) {
                        if (payloadLength < 88) { malformedCount++; parseError = "Укороченная Folder record"; break; }
                        folderCount++;
                        if (name.contains("HFS+ Private Data")) {
                            privateDataFolderId = u32(catalog, base + dataStart + 8);
                            privateDataValence = u32(catalog, base + dataStart + 4);
                        }
                    } else if (recordType == 2) {
                        if (payloadLength < 248) { malformedCount++; parseError = "Укороченная File record"; break; }
                        fileCount++;
                    } else if (recordType == 3 || recordType == 4) {
                        if (payloadLength < 10) { malformedCount++; parseError = "Укороченная Thread record"; break; }
                        int threadNameLength = u16(catalog, base + dataStart + 8);
                        if (10L + threadNameLength * 2L > payloadLength) {
                            malformedCount++; parseError = "Имя Thread record выходит за границы записи"; break;
                        }
                        if (recordType == 3) folderThreadCount++; else fileThreadCount++;
                    } else {
                        unknownCount++;
                    }
                    parsedCount++;
                    if (samples.size() < 8 && recordType >= 1 && recordType <= 4) {
                        String kindName = recordType == 1 ? "ПАПКА" :
                            recordType == 2 ? "ФАЙЛ" :
                            recordType == 3 ? "THREAD-ПАПКИ" : "THREAD-ФАЙЛА";
                        String shownName = name.isEmpty() ? "(пустое имя)" : name;
                        if (shownName.length() > 64) shownName = shownName.substring(0, 64) + "…";
                        samples.add(kindName + " | parentID=" + parentId + " | " + shownName);
                    }
                }
                if (!parseError.isEmpty()) break;
                if (forward == 0) {
                    if (current != lastLeaf) parseError = "Leaf-цепочка завершилась не на lastLeaf.";
                    break;
                }
                if (forward >= totalNodes) { parseError = "Forward-ссылка вышла за пределы B-tree."; break; }
                previous = current;
                current = forward;
            }

            StringBuilder report = new StringBuilder("РАЗБОР CATALOG RECORDS\n");
            report.append("Формат тома: ").append(magic).append('\n')
                .append("Размер Catalog fork: ").append(logicalSize).append(" байт\n")
                .append("Размер leaf-узла: ").append(nodeSize).append(" байт\n")
                .append("Обработано записей: ").append(parsedCount).append(" / ").append(expectedRecords).append('\n')
                .append("Папки: ").append(folderCount).append('\n')
                .append("Файлы: ").append(fileCount).append('\n')
                .append("Thread записей папок: ").append(folderThreadCount).append('\n')
                .append("Thread записей файлов: ").append(fileThreadCount).append('\n')
                .append("Неизвестные типы: ").append(unknownCount).append('\n')
                .append("Повреждённые записи: ").append(malformedCount).append('\n');
            if (privateDataFolderId >= 0) {
                report.append("HFS+ Private Data: folderID=").append(privateDataFolderId)
                    .append(", дочерних записей по Folder record: ").append(privateDataValence)
                    .append(privateDataValence == 0 ? " (папка пустая)" : " (папка содержит элементы)")
                    .append('\n');
            } else {
                report.append("HFS+ Private Data: запись папки не найдена или имя требует проверки декодирования.\n");
            }
            if (!samples.isEmpty()) {
                report.append("\nПримеры записей:\n");
                for (String sample : samples) report.append("  ").append(sample).append('\n');
            }
            if (parseError.isEmpty() && parsedCount == expectedRecords && malformedCount == 0)
                report.append("\nПроверка Catalog records: OK");
            else {
                report.append("\nПроверка Catalog records: НЕ ПОЛНОСТЬЮ ПРОЙДЕНА");
                if (!parseError.isEmpty()) report.append("\nПричина: ").append(parseError);
                else if (parsedCount != expectedRecords) report.append("\nПричина: число записей не совпало с header.");
            }
            return report.toString();
        }
    }

    /** Reads a byte range from the logical HFSX volume, decoding its BLKX run. */
    private static byte[] readVolumeRange(RandomAccessFile in, Partition volume,
                                          long dataForkLength, long offset, int length) throws Exception {
        if (offset < 0 || length < 0 ||
            offset > volume.sectorCount * 512L ||
            length > volume.sectorCount * 512L - offset)
            throw new Exception("Запрошенный диапазон выходит за границы HFSX.");
        byte[] result = new byte[length];
        long position = offset;
        int written = 0;
        while (written < length) {
            long sector = position / 512L;
            int withinSector = (int) (position % 512L);
            Run selected = null;
            for (Run run : volume.runs) {
                if (sector >= run.sectorStart && sector < run.sectorStart + run.sectors) {
                    selected = run; break;
                }
            }
            if (selected == null) throw new Exception("Для сектора " + sector + " нет BLKX run.");
            long runBytes = selected.sectors * 512L;
            long runByteOffset = (sector - selected.sectorStart) * 512L + withinSector;
            int amount = (int) Math.min(length - written, runBytes - runByteOffset);
            if (amount <= 0) throw new Exception("Пустой диапазон BLKX run.");
            if (selected.type == 0 || selected.type == 2) {
                // Sparse sectors are already zero-filled in result.
            } else if (selected.type == 1) {
                long absolute = volume.dataStart + selected.compressedOffset + runByteOffset;
                if (!range(absolute, amount, dataForkLength))
                    throw new Exception("RAW run выходит за границы data fork.");
                in.seek(absolute);
                in.readFully(result, written, amount);
            } else if (selected.type == 0x80000005L) {
                if (selected.compressedLength > 32L * 1024 * 1024 ||
                    runBytes > 32L * 1024 * 1024)
                    throw new Exception("ZLIB run превышает лимит 32 МБ.");
                byte[] compressed = new byte[(int) selected.compressedLength];
                long absolute = volume.dataStart + selected.compressedOffset;
                if (!range(absolute, compressed.length, dataForkLength))
                    throw new Exception("Сжатый run выходит за границы data fork.");
                in.seek(absolute);
                in.readFully(compressed);
                int expected = (int) runBytes;
                byte[] expanded;
                try (InflaterInputStream inflater = new InflaterInputStream(new ByteArrayInputStream(compressed));
                     ByteArrayOutputStream out = new ByteArrayOutputStream(expected)) {
                    byte[] buffer = new byte[8192];
                    int n, total = 0;
                    while ((n = inflater.read(buffer)) != -1) {
                        total += n;
                        if (total > expected) throw new Exception("ZLIB распаковал больше ожидаемого размера.");
                        out.write(buffer, 0, n);
                    }
                    if (total != expected) throw new Exception("ZLIB размер не совпал: " + total + " вместо " + expected);
                    expanded = out.toByteArray();
                }
                System.arraycopy(expanded, (int) runByteOffset, result, written, amount);
            } else {
                throw new Exception("Для Catalog fork встретился неподдерживаемый BLKX run " +
                    String.format(java.util.Locale.US, "0x%08X", selected.type) +
                    ". Пока поддерживаются RAW, ZERO и ZLIB.");
            }
            position += amount;
            written += amount;
        }
        return result;
    }

    private static int u16(byte[] b, int p) {
        return ((b[p] & 255) << 8) | (b[p + 1] & 255);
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
