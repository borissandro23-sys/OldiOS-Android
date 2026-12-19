package sys.borissandro23.oldios;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.security.MessageDigest;
import java.util.zip.InflaterInputStream;

/**
 * Read-only HFSX data-fork extractor.
 *
 * It reads the UDIF/BLKX stream directly, resolves catalog and file extents,
 * and writes files into an isolated staging directory before publishing it.
 */
public final class HfsxExtractor {
    private static final long KOLY_SIZE = 512L;
    private static final int XML_LIMIT = 16 * 1024 * 1024;
    private static final long MAX_TREE_BYTES = 64L * 1024 * 1024;
    private static final int IO_BUFFER_SIZE = 256 * 1024;
    private static final long MIN_FREE_RESERVE = 64L * 1024 * 1024;
    private static final long MAX_ZLIB_RUN_BYTES = 32L * 1024 * 1024;

    private HfsxExtractor() {}

    public interface ProgressListener {
        /** Return false to cancel the extraction. */
        boolean onProgress(long completedFiles, long totalFiles,
                           long writtenBytes, long totalBytes, String currentPath);
    }

    private static final class Extent {
        final long startBlock;
        final long blockCount;
        Extent(long startBlock, long blockCount) {
            this.startBlock = startBlock;
            this.blockCount = blockCount;
        }
    }

    private static final class Fork {
        final long logicalSize;
        final long totalBlocks;
        final List<Extent> inlineExtents;
        Fork(long logicalSize, long totalBlocks, List<Extent> extents) {
            this.logicalSize = logicalSize;
            this.totalBlocks = totalBlocks;
            this.inlineExtents = extents;
        }
    }

    private static final class Folder {
        final long id;
        final long parentId;
        final String name;
        final long ownerId, groupId, special;
        final int adminFlags, ownerFlags, fileMode;
        String relativePath;
        Folder(long id, long parentId, String name, long ownerId, long groupId,
               int adminFlags, int ownerFlags, int fileMode, long special) {
            this.id = id;
            this.parentId = parentId;
            this.name = name;
            this.ownerId = ownerId;
            this.groupId = groupId;
            this.adminFlags = adminFlags;
            this.ownerFlags = ownerFlags;
            this.fileMode = fileMode;
            this.special = special;
        }
    }

    private static final class FileEntry {
        final long id;
        final long parentId;
        final String name;
        final Fork dataFork;
        final Fork resourceFork;
        final int fileMode;
        final long ownerId, groupId, special;
        final int adminFlags, ownerFlags;
        final int catalogKeyLength, recordDataOffset, recordFlags;
        final String specialRawHex;
        final String finderType, finderCreator;
        String relativePath;
        List<Extent> resolvedExtents;
        FileEntry(long id, long parentId, String name, Fork dataFork, Fork resourceFork, int fileMode,
                  long ownerId, long groupId, int adminFlags, int ownerFlags,
                  long special, String finderType, String finderCreator,
                  int catalogKeyLength, int recordDataOffset, int recordFlags,
                  String specialRawHex) {
            this.id = id;
            this.parentId = parentId;
            this.name = name;
            this.dataFork = dataFork;
            this.resourceFork = resourceFork;
            this.fileMode = fileMode;
            this.ownerId = ownerId;
            this.groupId = groupId;
            this.adminFlags = adminFlags;
            this.ownerFlags = ownerFlags;
            this.special = special;
            this.catalogKeyLength = catalogKeyLength;
            this.recordDataOffset = recordDataOffset;
            this.recordFlags = recordFlags;
            this.specialRawHex = specialRawHex;
            this.finderType = finderType;
            this.finderCreator = finderCreator;
        }
        boolean isSymlink() { return (fileMode & 0xF000) == 0xA000; }
    }

    private static final class ExtentKey {
        final long fileId;
        final int forkType;
        final long startBlock;
        ExtentKey(long fileId, int forkType, long startBlock) {
            this.fileId = fileId;
            this.forkType = forkType;
            this.startBlock = startBlock;
        }
        @Override public boolean equals(Object other) {
            if (!(other instanceof ExtentKey)) return false;
            ExtentKey key = (ExtentKey) other;
            return fileId == key.fileId && forkType == key.forkType &&
                startBlock == key.startBlock;
        }
        @Override public int hashCode() {
            long value = fileId * 31L + forkType;
            value = value * 31L + startBlock;
            return (int) (value ^ (value >>> 32));
        }
    }

    private static final class IntegrityAudit {
        final long files;
        final long bytes;
        IntegrityAudit(long files, long bytes) {
            this.files = files;
            this.bytes = bytes;
        }
    }

    private static final class Catalog {
        final Map<Long, Folder> folders = new HashMap<>();
        final List<FileEntry> files = new ArrayList<>();
        long parsedRecords;
        long unknownRecords;
        String rawFolderSample;
        String rawRegularFileSample;
        String rawSymlinkSample;
    }

    private interface RecordVisitor {
        void visit(byte[] tree, int start, int end) throws Exception;
    }

    private static final class ProgressState {
        final ProgressListener listener;
        final long totalFiles;
        final long totalBytes;
        long completedFiles;
        long writtenBytes;
        String currentPath = "";
        ProgressState(ProgressListener listener, long totalFiles, long totalBytes) {
            this.listener = listener;
            this.totalFiles = totalFiles;
            this.totalBytes = totalBytes;
        }
        void update() throws IOException {
            if (listener != null && !listener.onProgress(completedFiles, totalFiles,
                    writtenBytes, totalBytes, currentPath)) {
                throw new IOException("Извлечение остановлено пользователем.");
            }
        }
    }

    /** Reads virtual HFSX byte ranges and caches the most recently inflated BLKX run. */
    private static final class VolumeReader {
        final RandomAccessFile input;
        final UdifInspector.Partition partition;
        final long dataForkLength;
        final long volumeBytes;
        private UdifInspector.Run cachedRun;
        private byte[] cachedInflated;

        VolumeReader(RandomAccessFile input, UdifInspector.Partition partition,
                     long dataForkLength) throws Exception {
            this.input = input;
            this.partition = partition;
            this.dataForkLength = dataForkLength;
            if (partition.sectorCount > Long.MAX_VALUE / 512L)
                throw new IOException("Размер HFSX-раздела переполняет адресное пространство.");
            this.volumeBytes = partition.sectorCount * 512L;
            long previousEnd = 0;
            for (UdifInspector.Run run : partition.runs) {
                if (run.sectors <= 0) continue;
                if (run.sectorStart < previousEnd ||
                    run.sectorStart > Long.MAX_VALUE - run.sectors) {
                    throw new IOException("BLKX runs не упорядочены или пересекаются.");
                }
                previousEnd = run.sectorStart + run.sectors;
            }
        }

        byte[] readBytes(long offset, int length) throws Exception {
            if (length < 0) throw new IOException("Отрицательная длина чтения.");
            byte[] result = new byte[length];
            read(offset, result, 0, length);
            return result;
        }

        void read(long offset, byte[] destination, int destinationOffset, int length)
                throws Exception {
            if (offset < 0 || length < 0 || destinationOffset < 0 ||
                destinationOffset > destination.length - length ||
                offset > volumeBytes || length > volumeBytes - offset) {
                throw new IOException("Чтение выходит за границы виртуального HFSX-раздела.");
            }
            long position = offset;
            int outputOffset = destinationOffset;
            int remaining = length;
            while (remaining > 0) {
                long sector = position / 512L;
                int withinSector = (int) (position % 512L);
                UdifInspector.Run run = findRun(sector);
                if (run == null) throw new IOException("Для сектора " + sector + " отсутствует BLKX run.");
                long runBytes = checkedMultiply(run.sectors, 512L, "Размер BLKX run");
                long runOffset = checkedAdd(checkedMultiply(sector - run.sectorStart, 512L,
                    "Смещение BLKX run"), withinSector, "Смещение BLKX run");
                long available = runBytes - runOffset;
                if (available <= 0) throw new IOException("Пустой участок BLKX run.");
                int amount = (int) Math.min((long) remaining, available);

                if (run.type == 0L || run.type == 2L) {
                    Arrays.fill(destination, outputOffset, outputOffset + amount, (byte) 0);
                } else if (run.type == 1L) {
                    long absolute = checkedAdd(partition.dataStart,
                        checkedAdd(run.compressedOffset, runOffset, "RAW offset"), "RAW offset");
                    if (!UdifInspector.range(absolute, amount, dataForkLength))
                        throw new IOException("RAW run выходит за границы data fork.");
                    input.seek(absolute);
                    input.readFully(destination, outputOffset, amount);
                } else if (run.type == 0x80000005L) {
                    byte[] expanded = inflate(run);
                    if (runOffset > expanded.length || amount > expanded.length - runOffset)
                        throw new IOException("Диапазон чтения выходит за распакованный ZLIB run.");
                    System.arraycopy(expanded, (int) runOffset, destination, outputOffset, amount);
                } else {
                    throw new IOException("Неподдерживаемый тип BLKX run: " +
                        String.format(Locale.US, "0x%08X", run.type));
                }

                position += amount;
                outputOffset += amount;
                remaining -= amount;
            }
        }

        private UdifInspector.Run findRun(long sector) {
            int low = 0;
            int high = partition.runs.size() - 1;
            while (low <= high) {
                int middle = (low + high) >>> 1;
                UdifInspector.Run run = partition.runs.get(middle);
                if (sector < run.sectorStart) {
                    high = middle - 1;
                } else if (sector >= run.sectorStart + run.sectors) {
                    low = middle + 1;
                } else {
                    return run;
                }
            }
            return null;
        }

        private byte[] inflate(UdifInspector.Run run) throws Exception {
            if (cachedRun == run && cachedInflated != null) return cachedInflated;
            long expectedLong = checkedMultiply(run.sectors, 512L, "Размер ZLIB run");
            if (expectedLong <= 0 || expectedLong > MAX_ZLIB_RUN_BYTES ||
                run.compressedLength <= 0 || run.compressedLength > MAX_ZLIB_RUN_BYTES) {
                throw new IOException("ZLIB run превышает лимит 32 МБ или имеет пустой размер.");
            }
            int expected = (int) expectedLong;
            byte[] compressed = new byte[(int) run.compressedLength];
            long absolute = checkedAdd(partition.dataStart, run.compressedOffset, "ZLIB offset");
            if (!UdifInspector.range(absolute, compressed.length, dataForkLength))
                throw new IOException("Сжатый ZLIB run выходит за границы data fork.");
            input.seek(absolute);
            input.readFully(compressed);

            ByteArrayOutputStream output = new ByteArrayOutputStream(expected);
            try (InflaterInputStream inflater =
                     new InflaterInputStream(new ByteArrayInputStream(compressed))) {
                byte[] buffer = new byte[16 * 1024];
                int count;
                int total = 0;
                while ((count = inflater.read(buffer)) != -1) {
                    total += count;
                    if (total > expected)
                        throw new IOException("ZLIB распаковал больше ожидаемого размера.");
                    output.write(buffer, 0, count);
                }
                if (total != expected)
                    throw new IOException("Размер ZLIB не совпал: " + total + " вместо " + expected);
            }
            cachedInflated = output.toByteArray();
            cachedRun = run;
            return cachedInflated;
        }
    }

    public static String extract(File dmg, File destination, ProgressListener listener)
            throws Exception {
        File fallback = destination == null ? null :
            new File(destination.getAbsoluteFile().getParentFile(), "ResourceForks");
        return extract(dmg, destination, fallback, listener);
    }

    public static String extract(File dmg, File destination, File resourceForkDirectory,
            ProgressListener listener) throws Exception {
        if (dmg == null || !dmg.isFile())
            throw new IOException("Расшифрованный DMG не найден.");
        if (destination == null)
            throw new IOException("Не задан каталог назначения.");

        File parent = destination.getAbsoluteFile().getParentFile();
        if (parent == null) throw new IOException("Не удалось определить родительский каталог.");
        if (!parent.exists() && !parent.mkdirs())
            throw new IOException("Не удалось создать каталог firmware.");

        File staging = new File(parent, destination.getName() + ".extracting");
        File backup = new File(parent, destination.getName() + ".previous");
        boolean published = false;
        deleteRecursively(staging);

        try (RandomAccessFile input = new RandomAccessFile(dmg, "r")) {
            long fileLength = dmg.length();
            if (fileLength < KOLY_SIZE) throw new IOException("Файл короче UDIF trailer.");
            input.seek(fileLength - KOLY_SIZE);
            byte[] trailer = new byte[512];
            input.readFully(trailer);
            if (!ascii(trailer, 0, "koly"))
                throw new IOException("Сигнатура koly отсутствует.");

            long headerSize = UdifInspector.u32(trailer, 8);
            long dataForkLength = UdifInspector.u64(trailer, 32);
            long xmlOffset = UdifInspector.u64(trailer, 216);
            long xmlLength = UdifInspector.u64(trailer, 224);
            long totalSectors = UdifInspector.u64(trailer, 492);
            if (headerSize != 512 || dataForkLength < 0 || totalSectors <= 0 ||
                totalSectors > Long.MAX_VALUE / 512L ||
                xmlLength <= 0 || xmlLength > XML_LIMIT ||
                !UdifInspector.range(xmlOffset, xmlLength, fileLength - KOLY_SIZE)) {
                throw new IOException("Некорректный UDIF trailer или XML plist.");
            }

            byte[] xml = new byte[(int) xmlLength];
            input.seek(xmlOffset);
            input.readFully(xml);
            List<UdifInspector.Partition> partitions =
                UdifInspector.parsePartitions(xml, dataForkLength, totalSectors);

            UdifInspector.Partition volume = null;
            for (UdifInspector.Partition candidate : partitions) {
                if (candidate.name != null &&
                    candidate.name.toLowerCase(Locale.US).contains("apple_hfsx")) {
                    volume = candidate;
                    break;
                }
            }
            if (volume == null) throw new IOException("Раздел Apple_HFSX не найден.");
            if (!volume.valid)
                throw new IOException("BLKX повреждён: " + volume.error);

            VolumeReader reader = new VolumeReader(input, volume, dataForkLength);
            byte[] volumeHeader = reader.readBytes(1024L, 512);
            String signature = new String(volumeHeader, 0, 2, StandardCharsets.US_ASCII);
            if (!"HX".equals(signature) && !"H+".equals(signature))
                throw new IOException("Сигнатура тома не HFSX/HFS+: " + signature);

            long allocationBlockSize = UdifInspector.u32(volumeHeader, 40);
            long totalAllocationBlocks = UdifInspector.u32(volumeHeader, 44);
            if (allocationBlockSize < 512 || allocationBlockSize > 1024 * 1024 ||
                (allocationBlockSize & (allocationBlockSize - 1)) != 0 ||
                totalAllocationBlocks <= 0 ||
                checkedMultiply(totalAllocationBlocks, allocationBlockSize,
                    "Размер allocation area") > reader.volumeBytes) {
                throw new IOException("Некорректная геометрия allocation-блоков HFSX.");
            }

            // The Extents Overflow file itself must be addressable by its eight inline extents.
            Fork extentsFork = parseFork(volumeHeader, 192);
            List<Extent> extentsFileMap = requireInlineCoverage(
                extentsFork, allocationBlockSize, totalAllocationBlocks, "Extents Overflow file");
            byte[] extentsTree = readForkBytes(reader, extentsFileMap, extentsFork,
                allocationBlockSize, totalAllocationBlocks, MAX_TREE_BYTES, "Extents Overflow file");
            Map<ExtentKey, List<Extent>> overflow = parseExtentsOverflow(extentsTree,
                totalAllocationBlocks);

            Fork catalogFork = parseFork(volumeHeader, 272);
            List<Extent> catalogMap = resolveForkExtents(catalogFork, 4L, 0,
                overflow, allocationBlockSize, totalAllocationBlocks, "Catalog file");
            byte[] catalogTree = readForkBytes(reader, catalogMap, catalogFork,
                allocationBlockSize, totalAllocationBlocks, MAX_TREE_BYTES, "Catalog file");
            Catalog catalog = parseCatalog(catalogTree);
            Fork attributesFork = parseFork(volumeHeader, 352);
            String attributesAudit = inspectAttributes(reader, attributesFork, overflow, catalog, allocationBlockSize, totalAllocationBlocks);
            String resourceForkAudit = extractCriticalResourceForks(reader, catalog, overflow,
                allocationBlockSize, totalAllocationBlocks, resourceForkDirectory);

            Folder rootFolder = catalog.folders.get(2L);
            if (rootFolder == null)
                throw new IOException("В Catalog отсутствует корневая папка CNID 2.");

            Map<Long, String> folderPaths = new HashMap<>();
            Map<String, Set<String>> usedNames = new HashMap<>();
            folderPaths.put(2L, "");
            for (Folder folder : catalog.folders.values()) {
                resolveFolderPath(folder.id, catalog.folders, folderPaths, usedNames);
            }

            long totalDataBytes = 0;
            long filesWithOverflow = 0;
            for (FileEntry file : catalog.files) {
                String parentPath = folderPaths.get(file.parentId);
                if (parentPath == null)
                    throw new IOException("У файла CNID " + file.id +
                        " не найдена родительская папка " + file.parentId + ".");
                String component = uniqueComponent(parentPath, file.name, file.id, usedNames);
                file.relativePath = joinPath(parentPath, component);
                file.resolvedExtents = resolveForkExtents(file.dataFork, file.id, 0,
                    overflow, allocationBlockSize, totalAllocationBlocks,
                    "Файл " + file.name + " (CNID " + file.id + ")");
                if (file.dataFork.inlineExtents.size() < file.resolvedExtents.size())
                    filesWithOverflow++;
                totalDataBytes = checkedAdd(totalDataBytes, file.dataFork.logicalSize,
                    "Суммарный размер файлов");
            }

            long reserve = Math.max(MIN_FREE_RESERVE, totalDataBytes / 40L);
            long requiredSpace = checkedAdd(totalDataBytes, reserve, "Требуемое свободное место");
            long availableSpace = parent.getUsableSpace();
            if (availableSpace < requiredSpace) {
                throw new IOException("Недостаточно свободного места для извлечения. " +
                    "Нужно около " + formatBytes(requiredSpace) + ", доступно " +
                    formatBytes(availableSpace) + ".");
            }

            if (staging.exists() && !deleteRecursively(staging))
                throw new IOException("Не удалось очистить временный каталог извлечения.");
            if (!staging.mkdirs())
                throw new IOException("Не удалось создать временный каталог извлечения.");

            List<Folder> orderedFolders = new ArrayList<>(catalog.folders.values());
            Collections.sort(orderedFolders, new Comparator<Folder>() {
                @Override public int compare(Folder a, Folder b) {
                    int length = Integer.compare(
                        a.relativePath == null ? 0 : a.relativePath.length(),
                        b.relativePath == null ? 0 : b.relativePath.length());
                    return length != 0 ? length : Long.compare(a.id, b.id);
                }
            });
            long createdDirectories = 1;
            for (Folder folder : orderedFolders) {
                if (folder.id == 2L) continue;
                File directory = safeChild(staging, folder.relativePath);
                if (!directory.exists() && !directory.mkdirs())
                    throw new IOException("Не удалось создать каталог: " + folder.relativePath);
                if (!directory.isDirectory())
                    throw new IOException("Путь каталога занят файлом: " + folder.relativePath);
                createdDirectories++;
            }

            ProgressState progress = new ProgressState(listener, catalog.files.size(), totalDataBytes);
            progress.update();
            long emptyFiles = 0;
            Map<String, String> sourceDigests = new HashMap<>();
            for (FileEntry file : catalog.files) {
                File target = safeChild(staging, file.relativePath);
                File targetParent = target.getParentFile();
                if (targetParent == null || (!targetParent.exists() && !targetParent.mkdirs()))
                    throw new IOException("Не удалось создать родительский каталог файла: " +
                        file.relativePath);
                if (!targetParent.isDirectory())
                    throw new IOException("Родительский путь не является каталогом: " +
                        file.relativePath);
                if (target.exists())
                    throw new IOException("Обнаружен конфликт имён при записи: " + file.relativePath);

                File temporary = new File(targetParent, target.getName() + ".part");
                if (temporary.exists() && !temporary.delete())
                    throw new IOException("Не удалось удалить временный файл: " + temporary.getName());
                progress.currentPath = file.relativePath;
                try {
                    String sourceSha256 = writeFork(reader, file.resolvedExtents, file.dataFork,
                        allocationBlockSize, totalAllocationBlocks, temporary, progress);
                    sourceDigests.put(file.relativePath, sourceSha256);
                    if (!temporary.renameTo(target))
                        throw new IOException("Не удалось опубликовать файл: " + file.relativePath);
                } catch (Exception e) {
                    temporary.delete();
                    throw e;
                }
                if (file.dataFork.logicalSize == 0) emptyFiles++;
                progress.completedFiles++;
                progress.update();
            }

            int symlinkCount = writeSymlinkManifest(staging, catalog.files);
            IntegrityAudit integrity = writeIntegrityManifest(staging, catalog.files, sourceDigests);
            int hardLinkAuditCount = writeHardLinkAudit(staging, catalog);
            int metadataEntries = writeMetadataManifest(staging, catalog);
            writeCriticalForkManifest(staging, catalog);

            // Keep the previous extraction until the new tree is completely ready.
            if (backup.exists() && !deleteRecursively(backup))
                throw new IOException("Не удалось удалить предыдущую резервную копию.");
            boolean hadOld = destination.exists();
            if (hadOld && !destination.renameTo(backup))
                throw new IOException("Не удалось переместить предыдущий каталог извлечения.");
            if (!staging.renameTo(destination)) {
                if (hadOld) backup.renameTo(destination);
                throw new IOException("Не удалось опубликовать новый каталог RootFS.");
            }
            published = true;
            if (backup.exists()) deleteRecursively(backup);

            StringBuilder report = new StringBuilder("ИЗВЛЕЧЕНИЕ HFSX ЗАВЕРШЕНО\n");
            report.append("Источник: ").append(dmg.getName()).append('\n')
                .append("Сигнатура тома: ").append(signature).append('\n')
                .append("Размер allocation-блока: ").append(allocationBlockSize).append(" байт\n")
                .append("Всего allocation-блоков: ").append(totalAllocationBlocks).append('\n')
                .append("Папок в Catalog: ").append(catalog.folders.size()).append('\n')
                .append("Создано каталогов: ").append(createdDirectories).append('\n')
                .append("Файлов в Catalog: ").append(catalog.files.size()).append('\n')
                .append("Извлечено файлов: ").append(progress.completedFiles).append('\n')
                .append("Пустых файлов: ").append(emptyFiles).append('\n')
                .append("Файлов с Extents Overflow: ").append(filesWithOverflow).append('\n')
                .append("Символических ссылок в Catalog: ").append(countSymlinks(catalog.files)).append('\n')
                .append("Цели ссылок записаны в manifest: ").append(symlinkCount).append('\n')
                .append("SHA-256 read-back: ").append(integrity.files).append(" / ")
                .append(catalog.files.size()).append(" файлов; ").append(integrity.bytes)
                .append(" байт проверено\n")
                .append("Записано data fork: ").append(progress.writtenBytes).append(" байт\n")
                .append("Неизвестных Catalog records: ").append(catalog.unknownRecords).append('\n')
                .append("Записи Catalog обработаны: ").append(catalog.parsedRecords).append('\n')
                .append(attributesAudit)
                .append(resourceForkAudit)
                .append("Resource fork extraction: completed\n")
                .append("Metadata manifest: ").append(metadataEntries).append(" записей; .oldios-metadata.tsv\n")
                .append("Extended attributes: отдельный экспорт пока не выполняется\n")
                .append("Каталог результата: ").append(destination.getAbsolutePath()).append('\n')
                .append("Проверка записи: все data fork записаны с ожидаемой длиной.");
            appendCatalogTargetAudit(report, catalog);
            appendCriticalForkAudit(report, catalog, destination);
            appendSymlinkResolutionAudit(report, catalog, destination);
            appendCatalogMissingTargetInvestigation(report, catalog);
            appendCatalogTargetNameAudit(report, catalog);
            appendCatalogRawRecordAudit(report, catalog);
            appendFolderMetadataAudit(report, catalog);
            appendMetadataConsistencyAudit(report, catalog);
            appendRootFsStructureAudit(report, catalog, symlinkCount);
            appendHardLinkCandidateAudit(report, catalog, hardLinkAuditCount);

            File fullReportFile = new File(destination, ".oldios-full-extraction-report.txt");
            writeReportFile(fullReportFile, report.toString());

            StringBuilder summary = new StringBuilder("ИЗВЛЕЧЕНИЕ HFSX ЗАВЕРШЕНО\n");
            summary.append("Файлов: ").append(progress.completedFiles).append(" / ")
                .append(catalog.files.size()).append('\n')
                .append("Папок: ").append(createdDirectories).append('\n')
                .append("SHA-256: ").append(integrity.files).append(" / ")
                .append(catalog.files.size()).append(" файлов проверено\n")
                .append("Записано: ").append(formatBytes(progress.writtenBytes)).append('\n')
                .append("Attributes B-tree: аудит завершён\n")
                .append("Resource Fork: 3/3 файлов извлечено\n")
                .append("Resource Fork report: ")
                .append(new File(resourceForkDirectory.getParentFile(), "Reports/oldios-resource-fork-report.txt").getAbsolutePath())
                .append('\n')
                .append("Подробный отчёт сохранён: ")
                .append(fullReportFile.getName()).append('\n')
                .append("Для повторного просмотра полный аудит запускать не нужно.");
            return summary.toString();
        } catch (Exception e) {
            if (staging.exists()) deleteRecursively(staging);
            if (e instanceof IOException) throw e;
            throw new IOException("Ошибка извлечения HFSX: " + e.getMessage(), e);
        } finally {
            if (!published && staging.exists()) deleteRecursively(staging);
        }
    }


    private static String extractCriticalResourceForks(VolumeReader reader, Catalog catalog,
            Map<ExtentKey, List<Extent>> overflow, long blockSize, long volumeBlocks,
            File outputDirectory) throws Exception {
        if (outputDirectory == null) throw new IOException("Не задан каталог ResourceForks.");
        if (!outputDirectory.exists() && !outputDirectory.mkdirs())
            throw new IOException("Не удалось создать каталог ResourceForks: " + outputDirectory);
        if (!outputDirectory.isDirectory() || !outputDirectory.canWrite())
            throw new IOException("Каталог ResourceForks недоступен для записи: " + outputDirectory);
        final long[] ids = {52564L, 51721L, 45110L};
        final String[] names = {"launchd", "dyld", "SpringBoard"};
        StringBuilder report = new StringBuilder("HFSX RESOURCE FORK AUDIT\n");
        report.append("Directory: ").append(outputDirectory.getAbsolutePath()).append('\n');
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        for (int i = 0; i < ids.length; i++) {
            FileEntry target = null;
            for (FileEntry candidate : catalog.files) {
                if (candidate.id == ids[i]) { target = candidate; break; }
            }
            if (target == null) throw new IOException(names[i] + ": Catalog CNID not found.");
            Fork fork = target.resourceFork;
            if (fork.logicalSize <= 0 || fork.logicalSize > 8L * 1024 * 1024)
                throw new IOException(names[i] + ": invalid Resource Fork size " + fork.logicalSize);
            List<Extent> extents = resolveForkExtents(fork, target.id, 0xFF,
                overflow, blockSize, volumeBlocks, names[i] + " Resource Fork");
            long covered = validateAndCountExtents(extents, volumeBlocks,
                names[i] + " Resource Fork");
            if (covered < ceilDiv(fork.logicalSize, blockSize) || covered < fork.totalBlocks)
                throw new IOException(names[i] + ": Resource Fork extents do not cover logical size.");
            byte[] bytes = readForkBytes(reader, extents, fork, blockSize, volumeBlocks,
                8L * 1024 * 1024, names[i] + " Resource Fork");
            if (bytes.length != fork.logicalSize)
                throw new IOException(names[i] + ": Resource Fork length mismatch.");
            digest.reset();
            String sha = digestHex(digest.digest(bytes));
            File targetFile = new File(outputDirectory, names[i] + ".resource");
            File temporary = new File(outputDirectory, names[i] + ".resource.tmp");
            if (temporary.exists() && !temporary.delete())
                throw new IOException("Cannot remove stale temporary file: " + temporary);
            try (FileOutputStream out = new FileOutputStream(temporary)) {
                out.write(bytes);
                out.flush();
                out.getFD().sync();
            }
            if (targetFile.exists() && !targetFile.delete()) {
                temporary.delete();
                throw new IOException("Cannot replace Resource Fork file: " + targetFile);
            }
            if (!temporary.renameTo(targetFile)) {
                temporary.delete();
                throw new IOException("Cannot publish Resource Fork file: " + targetFile);
            }
            if (targetFile.length() != fork.logicalSize)
                throw new IOException(names[i] + ": saved file length verification failed.");
            report.append('\n').append(names[i]).append(":\n")
                .append("  CNID: ").append(target.id).append('\n')
                .append("  Size: ").append(bytes.length).append(" bytes\n")
                .append("  SHA-256: ").append(sha).append('\n')
                .append("  Header[32]: ").append(hexBytes(bytes, 0, Math.min(32, bytes.length))).append('\n')
                .append("  Extents: ").append(formatExtents(extents)).append('\n')
                .append("  File: ").append(targetFile.getAbsolutePath()).append('\n')
                .append("  Status: EXTRACTED_AND_SIZE_VERIFIED\n");
        }
        report.append("\nDecompression: NOT STARTED; payload format requires inspection.\n");
        File reports = new File(outputDirectory.getParentFile(), "Reports");
        if (!reports.exists() && !reports.mkdirs())
            throw new IOException("Cannot create Resource Fork Reports directory.");
        File reportFile = new File(reports, "oldios-resource-fork-report.txt");
        writeReportFile(reportFile, report.toString());
        return report.toString();
    }

    /** Read-only audit of HFSX Attributes B-tree records for the three boot targets. */
    private static String inspectAttributes(VolumeReader reader, Fork attributesFork,
            Map<ExtentKey, List<Extent>> overflow, Catalog catalog, long blockSize, long volumeBlocks)
            throws Exception {
        StringBuilder out = new StringBuilder("\nHFSX ATTRIBUTES B-TREE AUDIT\n");
        out.append("Attributes Fork: logicalSize=").append(attributesFork.logicalSize)
            .append("; totalBlocks=").append(attributesFork.totalBlocks)
            .append("; inlineExtents=").append(formatExtents(attributesFork.inlineExtents)).append('\n');
        if (attributesFork.logicalSize == 0) {
            out.append("Status: EMPTY_ATTRIBUTES_FORK\n");
            return out.toString();
        }
        List<Extent> extents = resolveForkExtents(attributesFork, 8L, 0, overflow,
            blockSize, volumeBlocks, "Attributes file CNID 8");
        byte[] tree = readForkBytes(reader, extents, attributesFork, blockSize,
            volumeBlocks, MAX_TREE_BYTES, "Attributes file");
        final long[] ids = {52564L, 51721L, 45110L};
        final String[] names = {"launchd", "dyld", "SpringBoard"};
        final String[][] found = new String[3][];
        final long[] counts = new long[2];
        walkLeafRecords(tree, new RecordVisitor() {
            @Override public void visit(byte[] b, int start, int end) throws Exception {
                int keyLength = UdifInspector.u16(b, start);
                int key = start + 2;
                if (keyLength < 12 || keyLength > end - key)
                    throw new IOException("Некорректный HFSPlusAttrKey.");
                long cnid = UdifInspector.u32(b, key + 2);
                long startBlock = UdifInspector.u32(b, key + 6);
                int nameLength = UdifInspector.u16(b, key + 10);
                if (nameLength > 127 || 12L + nameLength * 2L > keyLength)
                    throw new IOException("Имя HFS attribute выходит за границы ключа.");
                String attrName = new String(b, key + 12, nameLength * 2, StandardCharsets.UTF_16BE);
                int data = key + keyLength;
                if ((data & 1) != 0) data++;
                if (data > end - 4) throw new IOException("Нет типа HFS attribute record.");
                long type = UdifInspector.u32(b, data);
                counts[0]++;
                int target = -1;
                for (int i=0;i<ids.length;i++) if (ids[i]==cnid) target=i;
                if (target<0) return;
                counts[1]++;
                StringBuilder line = new StringBuilder(names[target]).append(": ")
                    .append("CNID=").append(cnid).append("; name=").append(attrName)
                    .append("; startBlock=").append(startBlock)
                    .append("; recordType=0x").append(String.format(Locale.US,"%08X",type));
                if (type==0x10L) {
                    if (data>end-16) throw new IOException("Укороченная inline attribute запись.");
                    long size=UdifInspector.u32(b,data+12);
                    if (size>end-(data+16)) throw new IOException("Inline attribute выходит за запись.");
                    line.append("; inlineSize=").append(size);
                    if ("com.apple.decmpfs".equals(attrName)) {
                        int n=(int)Math.min(size,16L);
                        line.append("; header=").append(hexBytes(b,data+16,data+16+n));
                        if (size>=16 && ascii(b,data+16,"fpmc")) {
                            line.append("; decmpfsMagic=fpmc; compressionType=")
                                .append(u32le(b,data+20))
                                .append("; uncompressedSize=").append(u64le(b,data+24));
                        } else line.append("; decmpfsMagic=NOT_FPMC");
                    }
                } else if (type==0x20L) {
                    if (data>end-88) throw new IOException("Укороченная attribute fork-data запись.");
                    Fork fork=parseFork(b,data+8);
                    line.append("; forkLogicalSize=").append(fork.logicalSize)
                        .append("; forkTotalBlocks=").append(fork.totalBlocks)
                        .append("; inlineExtents=").append(formatExtents(fork.inlineExtents));
                } else if (type==0x30L) {
                    line.append("; extentRecordBytes=").append(end-data-4);
                } else {
                    line.append("; recordDataBytes=").append(end-data-4);
                }
                FileEntry targetFile = null;
                for (FileEntry candidate : catalog.files) {
                    if (candidate.id == cnid) { targetFile = candidate; break; }
                }
                if (targetFile == null) {
                    line.append("; RESOURCE_FORK_FILE_RECORD_NOT_FOUND");
                } else {
                    Fork resource = targetFile.resourceFork;
                    line.append("; resourceForkLogicalSize=").append(resource.logicalSize)
                        .append("; resourceForkTotalBlocks=").append(resource.totalBlocks)
                        .append("; resourceForkInlineExtents=").append(formatExtents(resource.inlineExtents));
                    if (resource.logicalSize > 0) {
                        List<Extent> resourceExtents = resolveForkExtents(resource, cnid, 0xFF,
                            overflow, blockSize, volumeBlocks, names[target] + " Resource Fork");
                        line.append("; resourceForkResolvedExtents=").append(formatExtents(resourceExtents));
                    }
                }
                if(found[target]==null) found[target]=new String[]{line.toString()};
                else {
                    String[] old=found[target];
                    String[] next=Arrays.copyOf(old,old.length+1);
                    next[old.length]=line.toString();found[target]=next;
                }
            }
        });
        out.append("B-tree records=").append(counts[0]).append("; target records=").append(counts[1]).append('\n');
        for(int i=0;i<names.length;i++){
            out.append(names[i]).append(": ");
            if(found[i]==null) out.append("NO_ATTRIBUTE_RECORDS\n");
            else {out.append('\n');for(String line:found[i])out.append("  ").append(line).append('\n');}
        }
        out.append("Metadata only: no Resource Fork extraction or decmpfs decompression.\n");
        return out.toString();
    }


    private static Catalog parseCatalog(byte[] tree) throws Exception {
        Catalog catalog = new Catalog();
        walkLeafRecords(tree, new RecordVisitor() {
            @Override public void visit(byte[] bytes, int start, int end) throws Exception {
                int keyLength = UdifInspector.u16(bytes, start);
                int keyStart = start + 2;
                if (keyLength < 6 || keyLength > end - keyStart)
                    throw new IOException("Некорректная длина Catalog key.");
                long parentId = UdifInspector.u32(bytes, keyStart);
                int nameLength = UdifInspector.u16(bytes, keyStart + 4);
                long requiredKey = 6L + nameLength * 2L;
                if (requiredKey > keyLength)
                    throw new IOException("Имя Catalog key выходит за границы ключа.");
                String name = new String(bytes, keyStart + 6,
                    nameLength * 2, StandardCharsets.UTF_16BE);
                int dataStart = keyStart + keyLength;
                if ((dataStart & 1) != 0) dataStart++;
                if (dataStart + 2 > end)
                    throw new IOException("Отсутствует Catalog recordType.");
                int recordType = UdifInspector.u16(bytes, dataStart);

                if (recordType == 1) {
                    if (end - dataStart < 88)
                        throw new IOException("Укороченная Folder record.");
                    long folderId = UdifInspector.u32(bytes, dataStart + 8);
                    if (folderId == 0)
                        throw new IOException("Folder record имеет CNID 0.");
                    long ownerId = UdifInspector.u32(bytes, dataStart + 32);
                    long groupId = UdifInspector.u32(bytes, dataStart + 36);
                    int adminFlags = bytes[dataStart + 40] & 255;
                    int ownerFlags = bytes[dataStart + 41] & 255;
                    int fileMode = UdifInspector.u16(bytes, dataStart + 42);
                    long special = UdifInspector.u32(bytes, dataStart + 44);
                    Folder folder = new Folder(folderId, parentId, name, ownerId,
                        groupId, adminFlags, ownerFlags, fileMode, special);
                    if (catalog.folders.put(folderId, folder) != null)
                        throw new IOException("Повторный CNID папки: " + folderId);
                    if (catalog.rawFolderSample == null) {
                        catalog.rawFolderSample = buildCatalogRecordSample(bytes, start, end,
                            keyLength, dataStart, recordType, parentId, folderId, 0);
                    }
                } else if (recordType == 2) {
                    if (end - dataStart < 248)
                        throw new IOException("Укороченная File record.");
                    long fileId = UdifInspector.u32(bytes, dataStart + 8);
                    if (fileId == 0)
                        throw new IOException("File record имеет CNID 0.");
                    long ownerId = UdifInspector.u32(bytes, dataStart + 32);
                    long groupId = UdifInspector.u32(bytes, dataStart + 36);
                    int adminFlags = bytes[dataStart + 40] & 255;
                    int ownerFlags = bytes[dataStart + 41] & 255;
                    int fileMode = UdifInspector.u16(bytes, dataStart + 42);
                    long special = UdifInspector.u32(bytes, dataStart + 44);
                    String specialRawHex = String.format(Locale.US, "%02X %02X %02X %02X",
                        bytes[dataStart + 44] & 255, bytes[dataStart + 45] & 255,
                        bytes[dataStart + 46] & 255, bytes[dataStart + 47] & 255);
                    int recordFlags = UdifInspector.u16(bytes, dataStart + 2);
                    String finderType = fourCC(bytes, dataStart + 48);
                    String finderCreator = fourCC(bytes, dataStart + 52);
                    Fork dataFork = parseFork(bytes, dataStart + 88);
                    Fork resourceFork = parseFork(bytes, dataStart + 168);
                    catalog.files.add(new FileEntry(fileId, parentId, name, dataFork, resourceFork,
                        fileMode, ownerId, groupId, adminFlags, ownerFlags, special,
                        finderType, finderCreator, keyLength, dataStart, recordFlags,
                        specialRawHex));
                    if ((fileMode & 0xF000) == 0xA000 &&
                            catalog.rawSymlinkSample == null) {
                        catalog.rawSymlinkSample = buildCatalogRecordSample(bytes, start, end,
                            keyLength, dataStart, recordType, parentId, fileId, fileMode);
                    } else if ((fileMode & 0xF000) != 0xA000 &&
                            catalog.rawRegularFileSample == null) {
                        catalog.rawRegularFileSample = buildCatalogRecordSample(bytes, start, end,
                            keyLength, dataStart, recordType, parentId, fileId, fileMode);
                    }
                } else if (recordType != 3 && recordType != 4) {
                    catalog.unknownRecords++;
                }
                catalog.parsedRecords++;
            }
        });
        Set<Long> ids = new HashSet<>();
        ids.addAll(catalog.folders.keySet());
        for (FileEntry file : catalog.files) {
            if (!ids.add(file.id))
                throw new IOException("CNID повторяется у файла/папки: " + file.id);
        }
        return catalog;
    }

    private static String buildCatalogRecordSample(byte[] bytes, int start, int end,
            int keyLength, int dataStart, int recordType, long parentId, long recordId,
            int fileMode) {
        StringBuilder sample = new StringBuilder();
        sample.append("recordStart=").append(start)
            .append(", recordEnd=").append(end)
            .append(", recordLength=").append(end - start)
            .append(", keyLength=").append(keyLength)
            .append(", dataStart=").append(dataStart)
            .append(", recordType=").append(recordType)
            .append(", parentID=").append(parentId)
            .append(", recordID=").append(recordId);
        if (recordType == 2) {
            sample.append(", fileMode=0x")
                .append(String.format(Locale.US, "%04X", fileMode));
        }
        sample.append("\n  key+record[0..63]: ")
            .append(hexBytes(bytes, start, Math.min(end, start + 64)));
        sample.append("\n  recordData[0..63]: ")
            .append(hexBytes(bytes, dataStart, Math.min(end, dataStart + 64)));
        return sample.toString();
    }

    private static String hexBytes(byte[] bytes, int start, int end) {
        StringBuilder hex = new StringBuilder();
        for (int i = start; i < end; i++) {
            if (i > start) hex.append(' ');
            hex.append(String.format(Locale.US, "%02X", bytes[i] & 255));
        }
        return hex.toString();
    }

    private static void appendCatalogRawRecordAudit(StringBuilder report, Catalog catalog) {
        report.append("\nHFSX RAW CATALOG RECORD AUDIT\n");
        report.append("Показаны первые 64 байта записи и первые 64 байта record data для образцов.\n");
        appendCatalogRawSample(report, "Каталог", catalog.rawFolderSample);
        appendCatalogRawSample(report, "Обычный файл", catalog.rawRegularFileSample);
        appendCatalogRawSample(report, "Символическая ссылка", catalog.rawSymlinkSample);
        report.append("Если образец отсутствует, соответствующая запись не найдена в Catalog.\n");
    }

    private static void appendCatalogRawSample(StringBuilder report, String label, String sample) {
        report.append(label).append(":\n");
        report.append(sample == null ? "  SAMPLE_NOT_FOUND\n" : "  " + sample + "\n");
    }

    private static void appendFolderMetadataAudit(StringBuilder report, Catalog catalog) {
        report.append("\nHFSX FOLDER BSD METADATA AUDIT\n");
        report.append("Папок проверено: ").append(catalog.folders.size()).append('\n');
        Map<String, Integer> groups = new java.util.TreeMap<>();
        int nonzeroSpecial = 0;
        int zeroMode = 0;
        for (Folder folder : catalog.folders.values()) {
            String key = String.format(Locale.US,
                "mode=0x%04X owner=%d group=%d admin=0x%02X ownerFlags=0x%02X special=0x%08X",
                folder.fileMode, folder.ownerId, folder.groupId, folder.adminFlags,
                folder.ownerFlags, folder.special);
            Integer count = groups.get(key);
            groups.put(key, count == null ? 1 : count + 1);
            if (folder.special != 0) nonzeroSpecial++;
            if (folder.fileMode == 0) zeroMode++;
        }
        report.append("Папок с ненулевым special: ").append(nonzeroSpecial).append('\n');
        report.append("Папок с fileMode=0: ").append(zeroMode).append('\n');
        report.append("Группы BSD metadata (до 20):\n");
        int shown = 0;
        for (Map.Entry<String, Integer> entry : groups.entrySet()) {
            if (shown++ >= 20) break;
            report.append("  ").append(entry.getKey()).append(" => ")
                .append(entry.getValue()).append('\n');
        }
        Folder root = catalog.folders.get(2L);
        if (root != null) {
            report.append("Root CNID=2: mode=0x")
                .append(String.format(Locale.US, "%04X", root.fileMode))
                .append(", owner=").append(root.ownerId)
                .append(", group=").append(root.groupId)
                .append(", admin=0x").append(String.format(Locale.US, "%02X", root.adminFlags))
                .append(", ownerFlags=0x").append(String.format(Locale.US, "%02X", root.ownerFlags))
                .append(", special=0x").append(String.format(Locale.US, "%08X", root.special))
                .append('\n');
        }
    }

    private static void appendMetadataConsistencyAudit(StringBuilder report, Catalog catalog) {
        report.append("\nHFSX BSD METADATA CONSISTENCY AUDIT\n");

        int folderTypeMismatch = 0;
        int folderZeroMode = 0;
        int fileRegular = 0;
        int fileSymlink = 0;
        int fileOtherType = 0;
        int fileZeroMode = 0;
        int zeroOwner = 0;
        int zeroGroup = 0;
        Map<String, Integer> fileTypes = new java.util.TreeMap<>();
        Map<String, Integer> specialByKind = new java.util.TreeMap<>();
        Map<String, Integer> specialValues = new java.util.TreeMap<>();
        Map<String, Integer> ownerCounts = new java.util.TreeMap<>();
        Map<String, Integer> groupCounts = new java.util.TreeMap<>();

        for (Folder folder : catalog.folders.values()) {
            int type = folder.fileMode & 0xF000;
            if (folder.fileMode == 0) folderZeroMode++;
            if (type != 0x4000) folderTypeMismatch++;
            if (folder.ownerId == 0) zeroOwner++;
            if (folder.groupId == 0) zeroGroup++;
            incrementCount(fileTypes, String.format(Locale.US, "folder:0x%04X", type));
            incrementCount(specialByKind, "folder special=" + hex32(folder.special));
            incrementCount(specialValues, hex32(folder.special));
            incrementCount(ownerCounts, String.valueOf(folder.ownerId));
            incrementCount(groupCounts, String.valueOf(folder.groupId));
        }

        for (FileEntry file : catalog.files) {
            int type = file.fileMode & 0xF000;
            String kind;
            if (file.fileMode == 0) fileZeroMode++;
            if (type == 0x8000) {
                fileRegular++;
                kind = "regular";
            } else if (type == 0xA000) {
                fileSymlink++;
                kind = "symlink";
            } else {
                fileOtherType++;
                kind = "other";
            }
            incrementCount(fileTypes, String.format(Locale.US, "%s:0x%04X", kind, type));
            if (file.ownerId == 0) zeroOwner++;
            if (file.groupId == 0) zeroGroup++;
            incrementCount(specialByKind, kind + " special=" + hex32(file.special));
            incrementCount(specialValues, hex32(file.special));
            incrementCount(ownerCounts, String.valueOf(file.ownerId));
            incrementCount(groupCounts, String.valueOf(file.groupId));
        }

        report.append("Папок с типом fileMode != S_IFDIR: ")
            .append(folderTypeMismatch).append(" / ").append(catalog.folders.size()).append('\n');
        report.append("Папок с fileMode=0: ").append(folderZeroMode).append('\n');
        report.append("Файлов S_IFREG: ").append(fileRegular).append('\n');
        report.append("Файлов S_IFLNK: ").append(fileSymlink).append('\n');
        report.append("Файлов с другими типами mode: ").append(fileOtherType).append('\n');
        report.append("Файлов с fileMode=0: ").append(fileZeroMode).append('\n');
        report.append("Записей с ownerID=0: ").append(zeroOwner).append('\n');
        report.append("Записей с groupID=0: ").append(zeroGroup).append('\n');

        report.append("Типы Catalog records по fileMode:\n");
        appendCountMap(report, fileTypes, 12);
        report.append("special по типу записи:\n");
        appendCountMap(report, specialByKind, 12);
        report.append("Распределение special (до 10 значений):\n");
        appendCountMap(report, specialValues, 10);
        report.append("Наиболее частые ownerID (до 10):\n");
        appendCountMap(report, ownerCounts, 10);
        report.append("Наиболее частые groupID (до 10):\n");
        appendCountMap(report, groupCounts, 10);

        if (folderTypeMismatch == 0 && folderZeroMode == 0 &&
            fileZeroMode == 0 && fileOtherType == 0) {
            report.append("Проверка типов fileMode: структурных несоответствий не найдено.\n");
        } else {
            report.append("Проверка типов fileMode: обнаружены значения для дополнительной проверки.\n");
        }
        report.append("Проверка ownerID/groupID и special носит описательный характер; ")
            .append("нулевые и нестандартные значения сами по себе не считаются ошибкой.\n");
    }

    private static void appendRootFsStructureAudit(StringBuilder report, Catalog catalog,
            int symlinkManifestCount) {
        report.append("\nHFSX ROOTFS STRUCTURE AUDIT\n");

        Set<Long> ids = new HashSet<>();
        int duplicateCnids = 0;
        for (Folder folder : catalog.folders.values()) {
            if (!ids.add(folder.id)) duplicateCnids++;
        }
        for (FileEntry file : catalog.files) {
            if (!ids.add(file.id)) duplicateCnids++;
        }

        Folder root = catalog.folders.get(2L);
        int invalidRoot = root == null || root.parentId != 1L ? 1 : 0;
        int missingFolderParents = 0;
        int unresolvedFolderPaths = 0;
        Set<String> siblingKeys = new HashSet<>();
        int duplicateSiblingNames = 0;

        for (Folder folder : catalog.folders.values()) {
            if (folder.id == 2L) continue;
            if (!catalog.folders.containsKey(folder.parentId)) missingFolderParents++;
            if (folder.relativePath == null) unresolvedFolderPaths++;
            String key = folder.parentId + "#" + folder.name;
            if (!siblingKeys.add(key)) duplicateSiblingNames++;
        }

        int missingFileParents = 0;
        int unresolvedFilePaths = 0;
        for (FileEntry file : catalog.files) {
            if (!catalog.folders.containsKey(file.parentId)) missingFileParents++;
            if (file.relativePath == null) unresolvedFilePaths++;
            String key = file.parentId + "#" + file.name;
            if (!siblingKeys.add(key)) duplicateSiblingNames++;
        }

        int symlinks = (int) countSymlinks(catalog.files);
        int missingSymlinkTargets = Math.max(0, symlinks - symlinkManifestCount);
        int extraSymlinkManifestEntries = Math.max(0, symlinkManifestCount - symlinks);

        report.append("Catalog CNID: ").append(ids.size())
            .append(" уникальных из ").append(catalog.folders.size() + catalog.files.size())
            .append("; повторов=").append(duplicateCnids).append('\n');
        report.append("Root CNID=2: ")
            .append(root == null ? "NOT_FOUND" : "FOUND, parent CNID=" + root.parentId)
            .append("; ошибок корня=").append(invalidRoot).append('\n');
        report.append("Папок с отсутствующим parent CNID: ")
            .append(missingFolderParents).append(" / ")
            .append(Math.max(0, catalog.folders.size() - 1)).append('\n');
        report.append("Файлов с отсутствующим parent CNID: ")
            .append(missingFileParents).append(" / ").append(catalog.files.size()).append('\n');
        report.append("Неразрешённых путей папок/файлов: ")
            .append(unresolvedFolderPaths).append(" / ").append(unresolvedFilePaths).append('\n');
        report.append("Повторных имён в одном parent CNID: ")
            .append(duplicateSiblingNames).append('\n');
        report.append("Symlink в Catalog: ").append(symlinks)
            .append("; записей в manifest=").append(symlinkManifestCount)
            .append("; без цели=").append(missingSymlinkTargets)
            .append("; лишних=").append(extraSymlinkManifestEntries).append('\n');

        boolean cnidOk = duplicateCnids == 0;
        boolean parentOk = invalidRoot == 0 && missingFolderParents == 0 &&
            missingFileParents == 0;
        boolean pathsOk = unresolvedFolderPaths == 0 && unresolvedFilePaths == 0 &&
            duplicateSiblingNames == 0;
        boolean symlinksOk = missingSymlinkTargets == 0 && extraSymlinkManifestEntries == 0;
        report.append("Проверка CNID: ").append(cnidOk ? "✓ OK" : "✕ FAIL").append('\n');
        report.append("Проверка parent CNID: ").append(parentOk ? "✓ OK" : "✕ FAIL").append('\n');
        report.append("Проверка дерева путей: ").append(pathsOk ? "✓ OK" : "✕ FAIL").append('\n');
        report.append("Проверка symlink manifest: ")
            .append(symlinksOk ? "✓ OK" : "! WARNING").append('\n');
        report.append("Аудит описывает структуру Catalog и sidecar manifest; ")
            .append("он не проверяет запуск бинарных файлов или полноту resource fork.\n");
    }

    private static void incrementCount(Map<String, Integer> counts, String key) {
        Integer old = counts.get(key);
        counts.put(key, old == null ? 1 : old + 1);
    }

    private static String hex32(long value) {
        return String.format(Locale.US, "0x%08X", value);
    }

    private static void appendCountMap(StringBuilder report, Map<String, Integer> counts,
            int limit) {
        List<Map.Entry<String, Integer>> entries =
            new ArrayList<>(counts.entrySet());
        Collections.sort(entries, new Comparator<Map.Entry<String, Integer>>() {
            @Override public int compare(Map.Entry<String, Integer> a,
                    Map.Entry<String, Integer> b) {
                int byCount = Integer.compare(b.getValue(), a.getValue());
                return byCount != 0 ? byCount : a.getKey().compareTo(b.getKey());
            }
        });
        int shown = 0;
        for (Map.Entry<String, Integer> entry : entries) {
            if (shown++ >= limit) break;
            report.append("  ").append(entry.getKey()).append(" => ")
                .append(entry.getValue()).append('\n');
        }
        if (entries.isEmpty()) report.append("  нет записей\n");
    }

    private static void appendHardLinkCandidateAudit(StringBuilder report, Catalog catalog,
            int auditRecordCount) {
        report.append("\nHFS+ HARDLINK AUDIT\n");
        report.append("Записей в полном sidecar-аудите: ").append(auditRecordCount).append('\n');

        Folder metadataFolder = null;
        int metadataFolderCandidates = 0;
        for (Folder folder : catalog.folders.values()) {
            if (folder.parentId == 2L &&
                folder.name.startsWith("\u0000\u0000\u0000\u0000") &&
                folder.name.endsWith("HFS+ Private Data")) {
                metadataFolder = folder;
                metadataFolderCandidates++;
            }
        }
        report.append("Каталог метаданных в корне: ");
        if (metadataFolder == null) {
            report.append("NOT_FOUND\n");
        } else {
            report.append("FOUND, CNID=").append(metadataFolder.id)
                .append(", имя=").append(metadataFolder.name.replace("\u0000", "\\0"))
                .append(", совпадений=").append(metadataFolderCandidates).append('\n');
        }

        if (metadataFolder != null) {
            int directFiles = 0;
            int directFolders = 0;
            report.append("Содержимое каталога метаданных (прямые дочерние записи):\n");
            for (Folder folder : catalog.folders.values()) {
                if (folder.parentId == metadataFolder.id) {
                    directFolders++;
                    if (directFolders + directFiles <= 40) {
                        report.append("  DIR ").append(escapeCatalogName(folder.name))
                            .append(" [CNID=").append(folder.id).append("]\n");
                    }
                }
            }
            for (FileEntry file : catalog.files) {
                if (file.parentId == metadataFolder.id) {
                    directFiles++;
                    if (directFolders + directFiles <= 40) {
                        report.append("  FILE ").append(escapeCatalogName(file.name))
                            .append(" [CNID=").append(file.id)
                            .append(", size=").append(file.dataFork.logicalSize)
                            .append(", Finder=").append(file.finderType).append("/")
                            .append(file.finderCreator).append(", special=").append(file.special).append("]\n");
                    }
                }
            }
            report.append("Прямых дочерних записей: папок=").append(directFolders)
                .append(", файлов=").append(directFiles).append('\n');
        }

        Map<String, Integer> specialPatterns = new java.util.TreeMap<>();
        for (FileEntry file : catalog.files) {
            String pattern = String.format(Locale.US, "mode=0x%04X Finder=%s/%s special=0x%08X",
                file.fileMode, file.finderType, file.finderCreator, file.special);
            Integer count = specialPatterns.get(pattern);
            specialPatterns.put(pattern, count == null ? 1 : count + 1);
        }
        report.append("Распределение fileMode/Finder/special (до 20 групп):\n");
        int patternShown = 0;
        for (Map.Entry<String, Integer> entry : specialPatterns.entrySet()) {
            if (patternShown++ >= 20) break;
            report.append("  ").append(entry.getKey()).append(" => ")
                .append(entry.getValue()).append('\n');
        }

        Map<Long, FileEntry> inodeFiles = new HashMap<>();
        Map<Long, Integer> hardLinkReferences = new HashMap<>();
        int inodeNameCount = 0;
        int hardLinkStubCount = 0;
        int malformedInodeNames = 0;
        int duplicateInodeRefs = 0;
        int nonzeroSpecialOther = 0;
        int deviceRecordsWithSpecial = 0;
        StringBuilder details = new StringBuilder();

        for (FileEntry file : catalog.files) {
            boolean inodeFile = metadataFolder != null &&
                file.parentId == metadataFolder.id && file.name.matches("iNode[0-9]+");
            boolean hardLinkStub = "hlnk".equals(file.finderType) &&
                "hfs+".equals(file.finderCreator);
            int kind = file.fileMode & 0xF000;
            boolean device = kind == 0x2000 || kind == 0x6000;

            if (inodeFile) {
                inodeNameCount++;
                try {
                    long reference = Long.parseLong(file.name.substring(5));
                    if (inodeFiles.put(reference, file) != null) duplicateInodeRefs++;
                    if (details.length() < 1800) {
                        details.append("iNode").append(reference)
                            .append(": CNID=").append(file.id)
                            .append(", linkCount=").append(file.special)
                            .append(", size=").append(file.dataFork.logicalSize).append('\n');
                    }
                } catch (NumberFormatException invalid) {
                    malformedInodeNames++;
                }
            }

            if (hardLinkStub) {
                hardLinkStubCount++;
                hardLinkReferences.put(file.special,
                    hardLinkReferences.containsKey(file.special)
                        ? hardLinkReferences.get(file.special) + 1 : 1);
                if (details.length() < 1800) {
                    details.append("hlnk stub: ").append(file.relativePath)
                        .append(", CNID=").append(file.id)
                        .append(", iNodeNum=").append(file.special).append('\n');
                }
            } else if (!inodeFile && file.special != 0) {
                if (device) deviceRecordsWithSpecial++;
                else nonzeroSpecialOther++;
            }
        }

        int matchedReferences = 0;
        int missingInodeTargets = 0;
        int inodeCountMismatches = 0;
        for (Map.Entry<Long, Integer> reference : hardLinkReferences.entrySet()) {
            FileEntry inode = inodeFiles.get(reference.getKey());
            if (inode == null) {
                missingInodeTargets++;
                report.append("MISSING iNode").append(reference.getKey())
                    .append(": hardlink stubs=").append(reference.getValue()).append('\n');
            } else {
                matchedReferences++;
                if (inode.special != reference.getValue()) {
                    inodeCountMismatches++;
                    report.append("COUNT_MISMATCH iNode").append(reference.getKey())
                        .append(": Catalog linkCount=").append(inode.special)
                        .append(", найдено stubs=").append(reference.getValue()).append('\n');
                }
            }
        }
        int inodeWithoutStub = 0;
        for (Long reference : inodeFiles.keySet()) {
            if (!hardLinkReferences.containsKey(reference)) inodeWithoutStub++;
        }

        report.append("Файлов iNode[число] внутри каталога метаданных: ")
            .append(inodeNameCount).append('\n');
        report.append("Hard link stubs (Finder hlnk/hfs+): ")
            .append(hardLinkStubCount).append('\n');
        report.append("Сопоставлено ссылок с iNode: ").append(matchedReferences).append('\n');
        report.append("Ссылок без iNode: ").append(missingInodeTargets).append('\n');
        report.append("iNode без stub: ").append(inodeWithoutStub).append('\n');
        report.append("Несовпадений linkCount: ").append(inodeCountMismatches).append('\n');
        report.append("Повторных iNode reference: ").append(duplicateInodeRefs)
            .append("; некорректных имён: ").append(malformedInodeNames).append('\n');
        report.append("special != 0 у прочих недевайсных записей: ")
            .append(nonzeroSpecialOther).append('\n');
        report.append("special у device-записей: ").append(deviceRecordsWithSpecial).append('\n');
        if (details.length() > 0) {
            report.append("Образцы hard link metadata:\n").append(details);
        }
        if (metadataFolder == null) {
            report.append("Статус: структура hard link не подтверждена; каталог метаданных не найден.\n");
        } else if (inodeNameCount > 0 && hardLinkStubCount > 0 &&
                missingInodeTargets == 0 && duplicateInodeRefs == 0) {
            report.append("Статус: обнаружены согласующиеся признаки HFS+ hard link; требуется проверка содержимого iNode data fork.\n");
        } else {
            report.append("Статус: полного набора признаков HFS+ hard link не обнаружено.\n");
        }
    }

    private static String escapeCatalogName(String name) {
        if (name == null) return "<null>";
        StringBuilder escaped = new StringBuilder();
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (c == 0) escaped.append("\\0");
            else if (Character.isISOControl(c)) escaped.append(String.format(Locale.US, "\\u%04X", (int) c));
            else escaped.append(c);
        }
        return escaped.toString();
    }

    /**
     * Resolves HFS symbolic links against the original Catalog namespace.
     * Android keeps link payloads as regular files; this audit never creates
     * host symlinks and never follows paths outside the extracted RootFS.
     */
    private static void appendSymlinkResolutionAudit(StringBuilder report, Catalog catalog,
            File staging) throws Exception {
        Map<String, Folder> foldersByPath = new HashMap<>();
        Map<String, FileEntry> filesByPath = new HashMap<>();
        Map<String, String> targets = new HashMap<>();
        for (Folder folder : catalog.folders.values()) {
            if (folder.relativePath != null) foldersByPath.put(folder.relativePath, folder);
        }
        for (FileEntry file : catalog.files) {
            if (file.relativePath != null) filesByPath.put(file.relativePath, file);
        }

        int total = 0;
        int targetRead = 0;
        for (FileEntry file : catalog.files) {
            if (!file.isSymlink()) continue;
            total++;
            String target = readSymlinkPayload(staging, file);
            if (target != null) {
                targets.put(file.relativePath, target);
                targetRead++;
            }
        }

        File manifest = new File(staging, ".oldios-symlink-resolution.tsv");
        int resolved = 0;
        int unresolved = 0;
        StringBuilder examples = new StringBuilder();
        try (FileOutputStream output = new FileOutputStream(manifest)) {
            output.write("path_b64\ttarget_b64\tstatus\tresolution\n"
                .getBytes(StandardCharsets.US_ASCII));
            for (FileEntry file : catalog.files) {
                if (!file.isSymlink()) continue;
                String target = targets.get(file.relativePath);
                String status;
                String resolution;
                if (target == null) {
                    status = "NO_TARGET";
                    resolution = "Цель ссылки не прочитана из payload";
                } else {
                    resolution = resolveCatalogPath(file.relativePath, foldersByPath,
                        filesByPath, targets);
                    status = resolution.startsWith("FOUND_") ? "RESOLVED" : "UNRESOLVED";
                }
                if ("RESOLVED".equals(status)) {
                    resolved++;
                } else {
                    unresolved++;
                    if (examples.length() < 5000) {
                        examples.append("  ").append(file.relativePath)
                            .append(" -> ").append(target == null ? "<нет цели>" : target)
                            .append(" [").append(resolution).append("]\n");
                    }
                }
                String path64 = android.util.Base64.encodeToString(
                    file.relativePath.getBytes(StandardCharsets.UTF_8), android.util.Base64.NO_WRAP);
                String target64 = target == null ? "" : android.util.Base64.encodeToString(
                    target.getBytes(StandardCharsets.UTF_8), android.util.Base64.NO_WRAP);
                String line = path64 + "\t" + target64 + "\t" + status + "\t" +
                    android.util.Base64.encodeToString(
                        resolution.getBytes(StandardCharsets.UTF_8), android.util.Base64.NO_WRAP) + "\n";
                output.write(line.getBytes(StandardCharsets.US_ASCII));
            }
            output.flush();
            output.getFD().sync();
        }

        report.append("\nHFSX SYMLINK TARGET RESOLUTION AUDIT\n");
        report.append("Ссылок в Catalog: ").append(total)
            .append("; цели прочитаны: ").append(targetRead)
            .append("; разрешены: ").append(resolved)
            .append("; не разрешены: ").append(unresolved).append('\n');
        report.append("Полный результат: .oldios-symlink-resolution.tsv\n");
        if (examples.length() > 0) {
            report.append("Примеры неразрешённых ссылок:\n").append(examples);
        }

        String[] expected = {
            "System/Library/Frameworks/IOKit.framework/Versions/A/Resources",
            "System/Library/PrivateFrameworks/GPUSupport.framework/PrivateHeaders",
            "System/Library/Filesystems/msdos.fs/Contents/Resources/newfs_msdos"
        };
        report.append("Проверка трёх ранее отсутствовавших путей с учётом symlink:\n");
        for (String path : expected) {
            report.append("  ").append(path).append(" => ")
                .append(resolveCatalogPath(path, foldersByPath, filesByPath, targets))
                .append('\n');
        }
    }

    private static String readSymlinkPayload(File staging, FileEntry file) throws Exception {
        File payload = safeChild(staging, file.relativePath);
        if (!payload.isFile() || payload.length() <= 0 || payload.length() > 4096) return null;
        byte[] bytes = new byte[(int) payload.length()];
        try (java.io.FileInputStream input = new java.io.FileInputStream(payload)) {
            int offset = 0;
            while (offset < bytes.length) {
                int count = input.read(bytes, offset, bytes.length - offset);
                if (count < 0) return null;
                offset += count;
            }
        }
        String target = new String(bytes, StandardCharsets.UTF_8);
        if (target.isEmpty() || target.indexOf('\0') >= 0 ||
            target.indexOf('\n') >= 0 || target.indexOf('\r') >= 0) return null;
        return target;
    }

    private static String resolveCatalogPath(String inputPath, Map<String, Folder> folders,
            Map<String, FileEntry> files, Map<String, String> targets) {
        ArrayList<String> pending = new ArrayList<>();
        String normalizedInput = inputPath == null ? "" : inputPath;
        String[] initial = normalizedInput.split("/");
        for (String part : initial) if (!part.isEmpty()) pending.add(part);
        String current = "";
        Set<String> visitedLinks = new HashSet<>();
        int linkHops = 0;

        while (!pending.isEmpty()) {
            String component = pending.remove(0);
            if (component.isEmpty() || ".".equals(component)) continue;
            if ("..".equals(component)) {
                int slash = current.lastIndexOf('/');
                current = slash < 0 ? "" : current.substring(0, slash);
                continue;
            }
            String candidate = current.isEmpty() ? component : current + "/" + component;
            Folder folder = folders.get(candidate);
            FileEntry file = files.get(candidate);

            if (file != null && file.isSymlink()) {
                if (++linkHops > 40) return "SYMLINK_LIMIT: превышено 40 переходов";
                if (!visitedLinks.add(candidate)) return "SYMLINK_LOOP: " + candidate;
                String target = targets.get(candidate);
                if (target == null) return "NO_TARGET: " + candidate;
                if (target.startsWith("/")) current = "";
                ArrayList<String> replacement = new ArrayList<>();
                for (String part : target.split("/")) {
                    if (!part.isEmpty()) replacement.add(part);
                }
                replacement.addAll(pending);
                pending = replacement;
                continue;
            }

            if (folder != null) {
                current = candidate;
                if (pending.isEmpty()) return "FOUND_DIRECTORY: " + current;
                continue;
            }
            if (file != null) {
                if (!pending.isEmpty()) return "BLOCKED_BY_FILE: " + candidate;
                return "FOUND_FILE: " + candidate;
            }
            return "MISSING: " + candidate;
        }
        if (current.isEmpty()) return "FOUND_ROOT";
        if (folders.containsKey(current)) return "FOUND_DIRECTORY: " + current;
        if (files.containsKey(current)) return "FOUND_FILE: " + current;
        return "MISSING: " + current;
    }

    private static void appendCatalogMissingTargetInvestigation(StringBuilder report, Catalog catalog) {
        report.append("\nHFSX MISSING TARGET INVESTIGATION\n");
        report.append("Путь проверяется покомпонентно по исходным parent CNID и именам Catalog.\n");
        appendCatalogPathTrace(report, catalog,
            "System/Library/Frameworks/IOKit.framework/Versions/A/Resources");
        appendCatalogPathTrace(report, catalog,
            "System/Library/PrivateFrameworks/GPUSupport.framework/PrivateHeaders");
        appendCatalogPathTrace(report, catalog,
            "System/Library/Filesystems/msdos.fs/Contents/Resources/newfs_msdos");
    }

    private static void appendCatalogPathTrace(StringBuilder report, Catalog catalog,
            String expectedPath) {
        report.append("PATH: ").append(expectedPath).append('\n');
        String[] parts = expectedPath.split("/");
        long parentId = 2L;
        StringBuilder resolved = new StringBuilder();
        for (int i = 0; i < parts.length; i++) {
            String component = parts[i];
            Folder foundFolder = null;
            FileEntry foundFile = null;
            int matches = 0;
            for (Folder folder : catalog.folders.values()) {
                if (folder.parentId == parentId && component.equals(folder.name)) {
                    foundFolder = folder;
                    matches++;
                }
            }
            for (FileEntry file : catalog.files) {
                if (file.parentId == parentId && component.equals(file.name)) {
                    foundFile = file;
                    matches++;
                }
            }
            if (matches == 1 && foundFolder != null) {
                if (resolved.length() > 0) resolved.append('/');
                resolved.append(component);
                report.append("  FOUND_DIR: ").append(component)
                    .append(" [CNID=").append(foundFolder.id)
                    .append(", parent=").append(foundFolder.parentId)
                    .append(", mode=0x")
                    .append(String.format(Locale.US, "%04X", foundFolder.fileMode))
                    .append("]\n");
                parentId = foundFolder.id;
                continue;
            }
            if (matches == 1 && foundFile != null) {
                if (resolved.length() > 0) resolved.append('/');
                resolved.append(component);
                report.append(i == parts.length - 1 ? "  FOUND_FILE: " : "  BLOCKED_BY_FILE: ")
                    .append(component).append(" [CNID=").append(foundFile.id)
                    .append(", parent=").append(foundFile.parentId)
                    .append(", size=").append(foundFile.dataFork.logicalSize)
                    .append(", mode=0x")
                    .append(String.format(Locale.US, "%04X", foundFile.fileMode))
                    .append(", special=0x")
                    .append(String.format(Locale.US, "%08X", foundFile.special))
                    .append(", Finder=").append(foundFile.finderType).append('/')
                    .append(foundFile.finderCreator).append("]\n");
                if (i != parts.length - 1)
                    report.append("  TRACE_STOP: промежуточный компонент является файлом.\n");
                return;
            }
            if (matches > 1) {
                report.append("  AMBIGUOUS_COMPONENT: ").append(component)
                    .append(" [совпадений=").append(matches).append(", parent=")
                    .append(parentId).append("]\n");
                return;
            }
            report.append("  MISSING_COMPONENT: ").append(component)
                .append(" [parent CNID=").append(parentId).append("]\n");
            int sameName = 0;
            for (Folder folder : catalog.folders.values()) {
                if (component.equals(folder.name)) {
                    sameName++;
                    report.append("    FOLDER_CANDIDATE: ").append(folder.relativePath)
                        .append(" [CNID=").append(folder.id).append(", parent=")
                        .append(folder.parentId).append("]\n");
                }
            }
            for (FileEntry file : catalog.files) {
                if (component.equals(file.name)) {
                    sameName++;
                    report.append("    FILE_CANDIDATE: ").append(file.relativePath)
                        .append(" [CNID=").append(file.id).append(", parent=")
                        .append(file.parentId).append(", size=")
                        .append(file.dataFork.logicalSize).append(", mode=0x")
                        .append(String.format(Locale.US, "%04X", file.fileMode))
                        .append(", Finder=").append(file.finderType).append('/')
                        .append(file.finderCreator).append("]\n");
                }
            }
            if (sameName == 0) report.append("    SAME_NAME_CANDIDATES: 0\n");
            return;
        }
    }

    private static void appendCatalogTargetNameAudit(StringBuilder report, Catalog catalog) {
        report.append("\nHFSX TARGET BASENAME AUDIT\n");
        String[] names = {"Resources", "PrivateHeaders", "newfs_msdos"};
        for (String expected : names) {
            int matches = 0;
            for (Folder folder : catalog.folders.values()) {
                if (expected.equals(folder.name)) {
                    matches++;
                    report.append("FOLDER ").append(expected).append(" => ")
                        .append(folder.relativePath).append(" [CNID=").append(folder.id)
                        .append(", parent=").append(folder.parentId).append("]\n");
                }
            }
            for (FileEntry file : catalog.files) {
                if (expected.equals(file.name)) {
                    matches++;
                    report.append("FILE ").append(expected).append(" => ")
                        .append(file.relativePath).append(" [CNID=").append(file.id)
                        .append(", parent=").append(file.parentId)
                        .append(", size=").append(file.dataFork.logicalSize).append("]\n");
                }
            }
            if (matches == 0) report.append("NO_BASENAME_MATCH: ").append(expected).append('\n');
        }
    }

    private static void appendCatalogTargetAudit(StringBuilder report, Catalog catalog) {
        report.append("\nHFSX CATALOG TARGET AUDIT\n");
        report.append("Проверка выполняется по исходным записям Catalog, до извлечения файлов.\n");
        appendCatalogTarget(report, catalog,
            "System/Library/Frameworks/IOKit.framework/Versions/A/Resources", true);
        appendCatalogTarget(report, catalog,
            "System/Library/PrivateFrameworks/GPUSupport.framework/PrivateHeaders", true);
        appendCatalogTarget(report, catalog,
            "System/Library/Filesystems/msdos.fs/Contents/Resources/newfs_msdos", false);
    }

    private static void writeCriticalForkManifest(File staging, Catalog catalog) throws IOException {
        File manifest = new File(staging, ".oldios-critical-forks.tsv");
        String[] targets = {
            "sbin/launchd", "usr/lib/dyld",
            "System/Library/CoreServices/SpringBoard.app/SpringBoard",
            "System/Library/Frameworks/IOKit.framework/Versions/A/IOKit",
            "System/Library/Frameworks/System.framework/Versions/B/System",
            "usr/lib/libSystem.B.dylib",
            "System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation",
            "System/Library/Frameworks/UIKit.framework/Versions/A/UIKit",
            "System/Library/Frameworks/QuartzCore.framework/Versions/A/QuartzCore"
        };
        try (FileOutputStream output = new FileOutputStream(manifest)) {
            output.write("path_b64\tcnid\tparent_cnid\tlogical_size\ttotal_blocks\tinline_extents\tresolved_extents\n"
                .getBytes(StandardCharsets.US_ASCII));
            for (String target : targets) {
                for (FileEntry file : catalog.files) {
                    if (!target.equals(file.relativePath)) continue;
                    String path64 = android.util.Base64.encodeToString(
                        file.relativePath.getBytes(StandardCharsets.UTF_8), android.util.Base64.NO_WRAP);
                    String line = path64 + "\t" + file.id + "\t" + file.parentId + "\t" +
                        file.dataFork.logicalSize + "\t" + file.dataFork.totalBlocks + "\t" +
                        formatExtents(file.dataFork.inlineExtents) + "\t" +
                        formatExtents(file.resolvedExtents) + "\n";
                    output.write(line.getBytes(StandardCharsets.US_ASCII));
                    break;
                }
            }
            output.flush();
            output.getFD().sync();
        }
    }

    private static void appendCriticalForkAudit(StringBuilder report, Catalog catalog, File root) {
        report.append("\nHFSX CRITICAL DATA FORK / EXTENTS AUDIT\n");
        report.append("Размеры и extents берутся из исходных File records Catalog.\n");
        String[][] targets = {
            {"launchd", "sbin/launchd"},
            {"dyld", "usr/lib/dyld"},
            {"SpringBoard", "System/Library/CoreServices/SpringBoard.app/SpringBoard"},
            {"IOKit", "System/Library/Frameworks/IOKit.framework/Versions/A/IOKit"},
            {"System", "System/Library/Frameworks/System.framework/Versions/B/System"},
            {"libSystem.B.dylib", "usr/lib/libSystem.B.dylib"},
            {"CoreFoundation", "System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation"},
            {"UIKit", "System/Library/Frameworks/UIKit.framework/Versions/A/UIKit"},
            {"QuartzCore", "System/Library/Frameworks/QuartzCore.framework/Versions/A/QuartzCore"}
        };
        int found = 0;
        int nonzeroCatalog = 0;
        int extractedMismatch = 0;
        for (String[] target : targets) {
            FileEntry match = null;
            for (FileEntry file : catalog.files) {
                if (target[1].equals(file.relativePath)) {
                    match = file;
                    break;
                }
            }
            report.append("- ").append(target[0]).append(": ");
            if (match == null) {
                report.append("NOT_IN_CATALOG; path=").append(target[1]).append('\n');
                continue;
            }
            found++;
            long logical = match.dataFork.logicalSize;
            if (logical > 0) nonzeroCatalog++;
            File extracted = new File(root, target[1].replace('/', File.separatorChar));
            boolean exists = extracted.isFile();
            long actual = exists ? extracted.length() : -1L;
            boolean matches = exists && actual == logical;
            if (!matches) extractedMismatch++;
            report.append("CNID=").append(match.id)
                .append("; parentCNID=").append(match.parentId)
                .append("; mode=0x").append(String.format(Locale.US, "%04X", match.fileMode))
                .append("; recordFlags=0x").append(String.format(Locale.US, "%04X", match.recordFlags))
                .append("; Catalog logicalSize=").append(logical)
                .append("; totalBlocks=").append(match.dataFork.totalBlocks)
                .append("; inlineExtents=").append(formatExtents(match.dataFork.inlineExtents))
                .append("; resolvedExtents=").append(formatExtents(match.resolvedExtents))
                .append("; extracted=").append(exists ? actual + " bytes" : "MISSING")
                .append("; sizeCheck=").append(matches ? "OK" : "MISMATCH")
                .append('\n');
        }
        report.append("Итого: найдено Catalog=").append(found).append("/").append(targets.length)
            .append("; с ненулевым logicalSize=").append(nonzeroCatalog)
            .append("; несоответствий извлечения=").append(extractedMismatch).append('/').append(targets.length)
            .append('\n');
        report.append("Если logicalSize=0 в Catalog, нулевой файл задан исходной записью; ");
        report.append("если logicalSize>0, но extracted=0 или MISSING, проблема возникла после чтения Catalog.\n");
    }

    private static String formatExtents(List<Extent> extents) {
        if (extents == null || extents.isEmpty()) return "[]";
        StringBuilder out = new StringBuilder("[");
        for (Extent extent : extents) {
            if (out.length() > 1) out.append(',');
            out.append(extent.startBlock).append('+').append(extent.blockCount);
        }
        return out.append(']').toString();
    }

    private static void appendCatalogTarget(StringBuilder report, Catalog catalog,
            String expectedPath, boolean directoryExpected) {
        for (Folder folder : catalog.folders.values()) {
            if (expectedPath.equals(folder.relativePath)) {
                report.append("FOUND_DIRECTORY: ").append(expectedPath)
                    .append(" [CNID=").append(folder.id)
                    .append(", parent CNID=").append(folder.parentId).append("]\n");
                return;
            }
        }
        for (FileEntry file : catalog.files) {
            if (expectedPath.equals(file.relativePath)) {
                report.append("FOUND_FILE: ").append(expectedPath)
                    .append(" [CNID=").append(file.id)
                    .append(", parent CNID=").append(file.parentId)
                    .append(", size=").append(file.dataFork.logicalSize)
                    .append(", mode=0x")
                    .append(String.format(Locale.US, "%04X", file.fileMode)).append("]\n");
                return;
            }
        }
        report.append("MISSING_IN_CATALOG: ").append(expectedPath)
            .append(directoryExpected ? " [ожидался каталог]" : " [ожидался файл]").append('\n');
    }

    private static String fourCC(byte[] bytes, int offset) {
        StringBuilder value = new StringBuilder(4);
        for (int i = 0; i < 4; i++) {
            int c = bytes[offset + i] & 255;
            value.append(c >= 32 && c <= 126 ? (char) c : '.');
        }
        return value.toString();
    }

    private static int writeHardLinkAudit(File staging, Catalog catalog) throws Exception {
        File manifest = new File(staging, ".oldios-hardlink-audit.tsv");
        Folder metadataFolder = null;
        for (Folder folder : catalog.folders.values()) {
            if (folder.parentId == 2L &&
                folder.name.startsWith("\u0000\u0000\u0000\u0000") &&
                folder.name.endsWith("HFS+ Private Data")) {
                metadataFolder = folder;
                break;
            }
        }
        int count = 0;
        try (FileOutputStream output = new FileOutputStream(manifest)) {
            output.write("path_b64\tcnid\tparent_cnid\tsize\tblocks\tmode\towner\tgroup\tadmin\towner_flags\tspecial\tfinder_type\tfinder_creator\n".getBytes(StandardCharsets.US_ASCII));
            for (FileEntry file : catalog.files) {
                boolean inodeName = metadataFolder != null && file.parentId == metadataFolder.id &&
                    file.name.matches("iNode[0-9]+");
                boolean metadataChild = metadataFolder != null && file.parentId == metadataFolder.id;
                boolean hardLinkStub = "hlnk".equals(file.finderType) && "hfs+".equals(file.finderCreator);
                if (file.dataFork.logicalSize != 0 && !inodeName && !metadataChild && !hardLinkStub) continue;
                String path64 = android.util.Base64.encodeToString(file.relativePath.getBytes(StandardCharsets.UTF_8), android.util.Base64.NO_WRAP);
                String line = path64 + "\t" + file.id + "\t" + file.parentId + "\t" + file.dataFork.logicalSize + "\t" + file.dataFork.totalBlocks + "\t" + String.format(Locale.US, "0x%04X", file.fileMode) + "\t" + file.ownerId + "\t" + file.groupId + "\t" + file.adminFlags + "\t" + file.ownerFlags + "\t" + file.special + "\t" + file.finderType + "\t" + file.finderCreator + "\n";
                output.write(line.getBytes(StandardCharsets.UTF_8));
                count++;
            }
            output.flush();
            output.getFD().sync();
        }
        return count;
    }
    private static long countSymlinks(List<FileEntry> files) {
        long count = 0;
        for (FileEntry file : files) if (file.isSymlink()) count++;
        return count;
    }

    /**
     * Android extraction keeps HFS symbolic links as ordinary payload files.
     * This sidecar preserves their Catalog type and target without creating
     * host filesystem symlinks or allowing absolute iOS paths to escape RootFS.
     */
    private static int writeSymlinkManifest(File staging, List<FileEntry> files) throws Exception {
        File manifest = new File(staging, ".oldios-symlinks.tsv");
        int written = 0;
        try (FileOutputStream output = new FileOutputStream(manifest)) {
            for (FileEntry file : files) {
                if (!file.isSymlink()) continue;
                File payload = safeChild(staging, file.relativePath);
                if (!payload.isFile() || payload.length() <= 0 || payload.length() > 4096) continue;
                byte[] targetBytes = new byte[(int) payload.length()];
                try (java.io.FileInputStream input = new java.io.FileInputStream(payload)) {
                    int offset = 0;
                    while (offset < targetBytes.length) {
                        int n = input.read(targetBytes, offset, targetBytes.length - offset);
                        if (n < 0) break;
                        offset += n;
                    }
                    if (offset != targetBytes.length) continue;
                }
                String target = new String(targetBytes, StandardCharsets.UTF_8);
                if (target.isEmpty() || target.indexOf('\n') >= 0 || target.indexOf('\r') >= 0) continue;
                String line = android.util.Base64.encodeToString(
                    file.relativePath.getBytes(StandardCharsets.UTF_8), android.util.Base64.NO_WRAP) +
                    "\t" + android.util.Base64.encodeToString(
                    targetBytes, android.util.Base64.NO_WRAP) + "\n";
                output.write(line.getBytes(StandardCharsets.US_ASCII));
                written++;
            }
            output.flush();
            output.getFD().sync();
        }
        return written;
    }

    private static Map<ExtentKey, List<Extent>> parseExtentsOverflow(
            byte[] tree, long totalAllocationBlocks) throws Exception {
        Map<ExtentKey, List<Extent>> result = new HashMap<>();
        if (tree.length == 0) return result;
        walkLeafRecords(tree, new RecordVisitor() {
            @Override public void visit(byte[] bytes, int start, int end) throws Exception {
                int keyLength = UdifInspector.u16(bytes, start);
                int keyStart = start + 2;
                if (keyLength != 10 || keyStart + keyLength > end)
                    throw new IOException("Некорректный HFSPlusExtentKey.");
                int forkType = bytes[keyStart] & 255;
                if (forkType != 0 && forkType != 255)
                    throw new IOException("Неизвестный forkType в Extents Overflow: " + forkType);
                long fileId = UdifInspector.u32(bytes, keyStart + 2);
                long startBlock = UdifInspector.u32(bytes, keyStart + 6);
                int dataStart = keyStart + keyLength;
                if ((dataStart & 1) != 0) dataStart++;
                if (dataStart > end - 64)
                    throw new IOException("Extents Overflow record короче 64 байт.");

                List<Extent> extents = new ArrayList<>();
                for (int i = 0; i < 8; i++) {
                    long physicalStart = UdifInspector.u32(bytes, dataStart + i * 8);
                    long count = UdifInspector.u32(bytes, dataStart + i * 8 + 4);
                    if (physicalStart == 0 && count == 0) break;
                    validateExtent(physicalStart, count, totalAllocationBlocks,
                        "Extents Overflow record");
                    extents.add(new Extent(physicalStart, count));
                }
                if (extents.isEmpty())
                    throw new IOException("Пустая запись Extents Overflow.");
                ExtentKey key = new ExtentKey(fileId, forkType, startBlock);
                if (result.put(key, extents) != null)
                    throw new IOException("Повторный ключ Extents Overflow для CNID " + fileId + ".");
            }
        });
        return result;
    }

    private static void walkLeafRecords(byte[] tree, RecordVisitor visitor) throws Exception {
        if (tree == null || tree.length < 512 || (tree[8] & 255) != 1)
            throw new IOException("B-tree не содержит корректный header node.");
        int nodeSize = UdifInspector.u16(tree, 32);
        long totalNodes = UdifInspector.u32(tree, 36);
        long firstLeaf = UdifInspector.u32(tree, 24);
        long lastLeaf = UdifInspector.u32(tree, 28);
        long declaredRecords = UdifInspector.u32(tree, 20);
        if (nodeSize < 512 || nodeSize > 32768 || (nodeSize & (nodeSize - 1)) != 0 ||
            totalNodes == 0 || totalNodes > tree.length / nodeSize ||
            declaredRecords > 10_000_000L ||
            (declaredRecords > 0 && (firstLeaf == 0 || lastLeaf == 0)) ||
            firstLeaf >= totalNodes || lastLeaf >= totalNodes) {
            throw new IOException("Некорректная геометрия B-tree.");
        }
        if (declaredRecords == 0) return;

        boolean[] visited = new boolean[(int) totalNodes];
        long current = firstLeaf;
        long previous = 0;
        long visitedRecords = 0;
        long visitedNodes = 0;
        boolean reachedLast = false;
        while (current != 0) {
            if (current >= totalNodes || visited[(int) current])
                throw new IOException("Цикл или ссылка за пределами B-tree leaf chain.");
            visited[(int) current] = true;
            visitedNodes++;
            if (visitedNodes > totalNodes)
                throw new IOException("Превышено число узлов B-tree.");

            int base = (int) (current * (long) nodeSize);
            if (!UdifInspector.range(base, nodeSize, tree.length))
                throw new IOException("Leaf-узел выходит за границы B-tree.");
            long forward = UdifInspector.u32(tree, base);
            long backward = UdifInspector.u32(tree, base + 4);
            int kind = tree[base + 8] & 255;
            int height = tree[base + 9] & 255;
            int records = UdifInspector.u16(tree, base + 10);
            if (kind != 0xFF || height != 1 || backward != previous)
                throw new IOException("Неверные ссылки или тип leaf-узла " + current + ".");
            int tableStart = nodeSize - 2 * (records + 1);
            if (records > (nodeSize - 14) / 2 || tableStart < 14)
                throw new IOException("Повреждена таблица смещений B-tree.");
            int previousStart = 13;
            for (int i = 0; i < records; i++) {
                int recordStart = UdifInspector.u16(tree, base + nodeSize - 2 * (i + 1));
                int recordEnd = i + 1 < records
                    ? UdifInspector.u16(tree, base + nodeSize - 2 * (i + 2))
                    : tableStart;
                if (recordStart < 14 || recordStart <= previousStart ||
                    recordEnd <= recordStart || recordEnd > tableStart) {
                    throw new IOException("Некорректные границы записи в leaf " + current + ".");
                }
                visitor.visit(tree, base + recordStart, base + recordEnd);
                previousStart = recordStart;
                visitedRecords++;
            }

            if (forward == 0) {
                if (current != lastLeaf)
                    throw new IOException("Leaf chain завершилась не на lastLeaf из header.");
                reachedLast = true;
                break;
            }
            if (forward >= totalNodes)
                throw new IOException("Forward-ссылка B-tree выходит за пределы дерева.");
            previous = current;
            current = forward;
        }
        if (!reachedLast || visitedRecords != declaredRecords)
            throw new IOException("Leaf chain не совпала с header: прочитано " +
                visitedRecords + " записей из " + declaredRecords + ".");
    }

    private static Fork parseFork(byte[] bytes, int offset) throws Exception {
        if (offset < 0 || offset > bytes.length - 80)
            throw new IOException("HFSPlusForkData выходит за границы структуры.");
        long logicalSize = UdifInspector.u64(bytes, offset);
        long totalBlocks = UdifInspector.u32(bytes, offset + 12);
        if (logicalSize < 0) throw new IOException("Отрицательный logicalSize fork.");
        List<Extent> extents = new ArrayList<>();
        for (int i = 0; i < 8; i++) {
            long start = UdifInspector.u32(bytes, offset + 16 + i * 8);
            long count = UdifInspector.u32(bytes, offset + 20 + i * 8);
            if (start == 0 && count == 0) continue;
            if (start == 0 || count == 0)
                throw new IOException("Неполный extent descriptor в fork.");
            extents.add(new Extent(start, count));
        }
        return new Fork(logicalSize, totalBlocks, extents);
    }

    private static List<Extent> requireInlineCoverage(Fork fork, long blockSize,
            long volumeBlocks, String label) throws Exception {
        List<Extent> extents = new ArrayList<>(fork.inlineExtents);
        long covered = validateAndCountExtents(extents, volumeBlocks, label);
        long required = Math.max(ceilDiv(fork.logicalSize, blockSize), fork.totalBlocks);
        if (covered < required)
            throw new IOException(label + " требует overflow extents, но не может быть прочитан без них.");
        return extents;
    }

    private static List<Extent> resolveForkExtents(Fork fork, long fileId, int forkType,
            Map<ExtentKey, List<Extent>> overflow, long blockSize, long volumeBlocks,
            String label) throws Exception {
        if (fork.logicalSize == 0) return new ArrayList<>();
        List<Extent> extents = new ArrayList<>(fork.inlineExtents);
        long covered = validateAndCountExtents(extents, volumeBlocks, label);
        long required = Math.max(ceilDiv(fork.logicalSize, blockSize), fork.totalBlocks);
        if (required > volumeBlocks)
            throw new IOException(label + " объявляет больше блоков, чем есть в томе.");
        int lookupCount = 0;
        while (covered < required) {
            if (covered > 0xFFFFFFFFL)
                throw new IOException(label + " превышает диапазон startBlock в Extents Overflow.");
            ExtentKey key = new ExtentKey(fileId, forkType, covered);
            List<Extent> next = overflow.get(key);
            if (next == null)
                throw new IOException(label + ": отсутствует Extents Overflow record для startBlock=" +
                    covered + ".");
            long before = covered;
            for (Extent extent : next) {
                validateExtent(extent.startBlock, extent.blockCount, volumeBlocks, label);
                extents.add(extent);
                covered = checkedAdd(covered, extent.blockCount, label + " block count");
            }
            if (covered <= before)
                throw new IOException(label + ": Extents Overflow не добавил блоки.");
            if (++lookupCount > 100000)
                throw new IOException(label + ": слишком много Extents Overflow records.");
        }
        return extents;
    }

    private static byte[] readForkBytes(VolumeReader reader, List<Extent> extents, Fork fork,
            long blockSize, long volumeBlocks, long maxBytes, String label) throws Exception {
        if (fork.logicalSize > maxBytes || fork.logicalSize > Integer.MAX_VALUE)
            throw new IOException(label + " слишком велик для чтения в память: " +
                fork.logicalSize + " байт.");
        byte[] result = new byte[(int) fork.logicalSize];
        if (result.length == 0) return result;
        copyForkRange(reader, extents, blockSize, volumeBlocks, 0,
            result, 0, result.length, label);
        return result;
    }

    private static void copyForkRange(VolumeReader reader, List<Extent> extents,
            long blockSize, long volumeBlocks, long forkOffset,
            byte[] destination, int destinationOffset, int length, String label) throws Exception {
        long remaining = length;
        long logicalPosition = forkOffset;
        int output = destinationOffset;
        for (Extent extent : extents) {
            long extentBytes = checkedMultiply(extent.blockCount, blockSize, label + " extent size");
            if (logicalPosition >= extentBytes) {
                logicalPosition -= extentBytes;
                continue;
            }
            long within = logicalPosition;
            long amountLong = Math.min(remaining, extentBytes - within);
            long physical = checkedAdd(checkedMultiply(extent.startBlock, blockSize,
                label + " physical offset"), within, label + " physical offset");
            if (physical > checkedMultiply(volumeBlocks, blockSize, label + " volume size") ||
                amountLong > checkedMultiply(volumeBlocks, blockSize, label + " volume size") - physical)
                throw new IOException(label + " физический диапазон выходит за границы тома.");
            int amount = (int) amountLong;
            reader.read(physical, destination, output, amount);
            output += amount;
            remaining -= amount;
            logicalPosition = 0;
            if (remaining == 0) return;
        }
        if (remaining != 0)
            throw new IOException(label + " extents покрывают не весь logicalSize.");
    }

    private static String writeFork(VolumeReader reader, List<Extent> extents, Fork fork,
            long blockSize, long volumeBlocks, File temporary, ProgressState progress)
            throws Exception {
        MessageDigest sourceDigest = MessageDigest.getInstance("SHA-256");
        long remaining = fork.logicalSize;
        long totalVolumeBytes = checkedMultiply(volumeBlocks, blockSize, "Размер тома");
        byte[] buffer = new byte[IO_BUFFER_SIZE];
        try (FileOutputStream output = new FileOutputStream(temporary)) {
            for (Extent extent : extents) {
                if (remaining == 0) break;
                long extentBytes = checkedMultiply(extent.blockCount, blockSize, "Размер extent");
                long toRead = Math.min(remaining, extentBytes);
                long physical = checkedMultiply(extent.startBlock, blockSize, "Физический offset");
                if (physical > totalVolumeBytes || toRead > totalVolumeBytes - physical)
                    throw new IOException("Extent выходит за границы виртуального тома.");
                long inside = 0;
                while (inside < toRead) {
                    int amount = (int) Math.min((long) buffer.length, toRead - inside);
                    reader.read(physical + inside, buffer, 0, amount);
                    sourceDigest.update(buffer, 0, amount);
                    output.write(buffer, 0, amount);
                    inside += amount;
                    remaining -= amount;
                    progress.writtenBytes = checkedAdd(progress.writtenBytes, amount,
                        "Счётчик записанных байтов");
                    progress.update();
                }
            }
            if (remaining != 0)
                throw new IOException("Extents не покрывают data fork: осталось " + remaining + " байт.");
            output.flush();
            output.getFD().sync();
        }
        if (temporary.length() != fork.logicalSize)
            throw new IOException("Размер записанного файла не совпал с data fork.");
        return digestHex(sourceDigest.digest());
    }

    /**
     * Writes portable HFS+ Catalog metadata without changing host filesystem attributes.
     * Paths are Base64-encoded so tabs, newlines and non-ASCII names remain unambiguous.
     */
    private static int writeMetadataManifest(File staging, Catalog catalog) throws Exception {
        File manifest = new File(staging, ".oldios-metadata.tsv");
        int entries = 0;
        try (FileOutputStream output = new FileOutputStream(manifest)) {
            output.write(("kind\tpath_b64\tcnid\tparent_cnid\tmode_octal\towner\tgroup" +
                "\tadmin_flags\towner_flags\tfinder_type\tfinder_creator\trecord_flags" +
                "\tspecial\tdata_fork_size\tresource_fork_size\n")
                .getBytes(StandardCharsets.US_ASCII));
            List<Folder> folders = new ArrayList<>(catalog.folders.values());
            Collections.sort(folders, new Comparator<Folder>() {
                @Override public int compare(Folder a, Folder b) {
                    return Long.compare(a.id, b.id);
                }
            });
            for (Folder folder : folders) {
                String path = folder.relativePath == null ? "" : folder.relativePath;
                String path64 = android.util.Base64.encodeToString(
                    path.getBytes(StandardCharsets.UTF_8), android.util.Base64.NO_WRAP);
                String line = "DIR\t" + path64 + "\t" + folder.id + "\t" +
                    folder.parentId + "\t" + String.format(Locale.US, "%04o", folder.fileMode) +
                    "\t" + folder.ownerId + "\t" + folder.groupId + "\t" +
                    folder.adminFlags + "\t" + folder.ownerFlags + "\t\t\t\t" +
                    folder.special + "\t0\t0\n";
                output.write(line.getBytes(StandardCharsets.US_ASCII));
                entries++;
            }
            for (FileEntry file : catalog.files) {
                String path = file.relativePath == null ? "" : file.relativePath;
                String path64 = android.util.Base64.encodeToString(
                    path.getBytes(StandardCharsets.UTF_8), android.util.Base64.NO_WRAP);
                String line = "FILE\t" + path64 + "\t" + file.id + "\t" +
                    file.parentId + "\t" + String.format(Locale.US, "%04o", file.fileMode) +
                    "\t" + file.ownerId + "\t" + file.groupId + "\t" +
                    file.adminFlags + "\t" + file.ownerFlags + "\t" +
                    file.finderType + "\t" + file.finderCreator + "\t" +
                    file.recordFlags + "\t" + file.special + "\t" +
                    file.dataFork.logicalSize + "\t" + file.resourceFork.logicalSize + "\n";
                output.write(line.getBytes(StandardCharsets.US_ASCII));
                entries++;
            }
            output.flush();
            output.getFD().sync();
        }
        return entries;
    }

    private static IntegrityAudit writeIntegrityManifest(File staging, List<FileEntry> files,
            Map<String, String> sourceDigests) throws Exception {
        File manifest = new File(staging, ".oldios-integrity.tsv");
        long verifiedFiles = 0;
        long verifiedBytes = 0;
        byte[] buffer = new byte[IO_BUFFER_SIZE];
        try (FileOutputStream output = new FileOutputStream(manifest)) {
            output.write("path_b64\tsize\tsha256\n".getBytes(StandardCharsets.US_ASCII));
            for (FileEntry entry : files) {
                File extracted = safeChild(staging, entry.relativePath);
                if (!extracted.isFile() || extracted.length() != entry.dataFork.logicalSize)
                    throw new IOException("Read-back integrity: размер файла не совпал: " + entry.relativePath);
                String expected = sourceDigests.get(entry.relativePath);
                if (expected == null)
                    throw new IOException("Read-back integrity: отсутствует исходный SHA-256: " + entry.relativePath);
                MessageDigest actualDigest = MessageDigest.getInstance("SHA-256");
                try (java.io.FileInputStream input = new java.io.FileInputStream(extracted)) {
                    int count;
                    while ((count = input.read(buffer)) != -1) actualDigest.update(buffer, 0, count);
                }
                String actual = digestHex(actualDigest.digest());
                if (!expected.equals(actual))
                    throw new IOException("Read-back integrity: SHA-256 не совпал: " + entry.relativePath);
                String path64 = android.util.Base64.encodeToString(
                    entry.relativePath.getBytes(StandardCharsets.UTF_8), android.util.Base64.NO_WRAP);
                String line = path64 + "\t" + entry.dataFork.logicalSize + "\t" + actual + "\n";
                output.write(line.getBytes(StandardCharsets.US_ASCII));
                verifiedFiles++;
                verifiedBytes = checkedAdd(verifiedBytes, entry.dataFork.logicalSize,
                    "Счётчик проверенных байтов");
            }
            output.flush();
            output.getFD().sync();
        }
        if (verifiedFiles != files.size())
            throw new IOException("Read-back integrity: проверены не все файлы.");
        return new IntegrityAudit(verifiedFiles, verifiedBytes);
    }

    private static void writeReportFile(File file, String content) throws IOException {
        try (FileOutputStream output = new FileOutputStream(file)) {
            output.write(content.getBytes(StandardCharsets.UTF_8));
            output.flush();
            output.getFD().sync();
        }
    }

    private static String digestHex(byte[] digest) {
        StringBuilder out = new StringBuilder(digest.length * 2);
        for (byte value : digest) out.append(String.format(Locale.US, "%02x", value & 255));
        return out.toString();
    }

    private static long validateAndCountExtents(List<Extent> extents,
            long volumeBlocks, String label) throws Exception {
        long total = 0;
        for (Extent extent : extents) {
            validateExtent(extent.startBlock, extent.blockCount, volumeBlocks, label);
            total = checkedAdd(total, extent.blockCount, label + " totalBlocks");
        }
        return total;
    }

    private static void validateExtent(long start, long count, long volumeBlocks,
            String label) throws Exception {
        if (start <= 0 || count <= 0 || start > volumeBlocks || count > volumeBlocks - start)
            throw new IOException(label + " содержит extent вне allocation area.");
    }

    private static String resolveFolderPath(long id, Map<Long, Folder> folders,
            Map<Long, String> resolved, Map<String, Set<String>> usedNames) throws Exception {
        String known = resolved.get(id);
        if (known != null) return known;
        List<Folder> chain = new ArrayList<>();
        Set<Long> visiting = new HashSet<>();
        long current = id;
        String base = "";
        while (current != 2L) {
            known = resolved.get(current);
            if (known != null) {
                base = known;
                break;
            }
            if (!visiting.add(current))
                throw new IOException("Обнаружен цикл в дереве папок около CNID " + current + ".");
            Folder folder = folders.get(current);
            if (folder == null)
                throw new IOException("Не найдена папка-родитель с CNID " + current + ".");
            if (folder.parentId == 1L)
                throw new IOException("Неожиданная папка верхнего уровня с CNID " + current + ".");
            chain.add(folder);
            current = folder.parentId;
        }
        if (current == 2L) base = "";
        for (int i = chain.size() - 1; i >= 0; i--) {
            Folder folder = chain.get(i);
            String component = uniqueComponent(base, folder.name, folder.id, usedNames);
            base = joinPath(base, component);
            folder.relativePath = base;
            resolved.put(folder.id, base);
        }
        return base;
    }

    private static String uniqueComponent(String parentPath, String rawName, long id,
            Map<String, Set<String>> usedNames) {
        String base = sanitizeComponent(rawName, id);
        Set<String> used = usedNames.get(parentPath);
        if (used == null) {
            used = new HashSet<>();
            usedNames.put(parentPath, used);
        }
        if (used.add(base)) return base;
        String candidate = base + "~" + id;
        if (used.add(candidate)) return candidate;
        int suffix = 2;
        while (!used.add(candidate + "-" + suffix)) suffix++;
        return candidate + "-" + suffix;
    }

    private static String sanitizeComponent(String raw, long id) {
        String value = raw == null ? "" : raw;
        int start = 0;
        int end = value.length();
        while (start < end && Character.isISOControl(value.charAt(start))) start++;
        while (end > start && Character.isISOControl(value.charAt(end - 1))) end--;
        value = value.substring(start, end);
        StringBuilder safe = new StringBuilder();
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '/' || c == '\\' || Character.isISOControl(c)) safe.append('_');
            else safe.append(c);
        }
        String result = safe.toString().trim();
        if (result.isEmpty() || ".".equals(result) || "..".equals(result))
            result = "_unnamed_" + id;
        return result;
    }

    private static String joinPath(String parent, String component) {
        return parent == null || parent.isEmpty() ? component : parent + "/" + component;
    }

    private static File safeChild(File root, String relative) throws Exception {
        if (relative == null || relative.isEmpty())
            throw new IOException("Пустой относительный путь.");
        File child = new File(root, relative.replace('/', File.separatorChar));
        String rootPath = root.getCanonicalPath() + File.separator;
        String childPath = child.getCanonicalPath();
        if (!childPath.startsWith(rootPath))
            throw new IOException("Обнаружен небезопасный путь извлечения.");
        return child;
    }

    private static boolean deleteRecursively(File file) {
        if (file == null || !file.exists()) return true;
        if (file.isDirectory()) {
            File[] children = file.listFiles();
            if (children != null) {
                for (File child : children) {
                    if (!deleteRecursively(child)) return false;
                }
            }
        }
        return file.delete();
    }

    private static long ceilDiv(long value, long divisor) throws IOException {
        if (value < 0 || divisor <= 0) throw new IOException("Некорректное деление размеров fork.");
        return value == 0 ? 0 : 1 + (value - 1) / divisor;
    }

    private static long checkedMultiply(long a, long b, String label) throws IOException {
        if (a < 0 || b < 0 || (a != 0 && b > Long.MAX_VALUE / a))
            throw new IOException(label + ": переполнение.");
        return a * b;
    }

    private static long checkedAdd(long a, long b, String label) throws IOException {
        if (a < 0 || b < 0 || a > Long.MAX_VALUE - b)
            throw new IOException(label + ": переполнение.");
        return a + b;
    }


    private static long u32le(byte[] b, int p) {
        return ((long)(b[p] & 255)) | ((long)(b[p+1] & 255) << 8) |
            ((long)(b[p+2] & 255) << 16) | ((long)(b[p+3] & 255) << 24);
    }

    private static long u64le(byte[] b, int p) throws IOException {
        long low = u32le(b, p);
        long high = u32le(b, p + 4);
        if ((high & 0x80000000L) != 0)
            throw new IOException("decmpfs uncompressedSize exceeds signed 64-bit range.");
        return (high << 32) | low;
    }

    private static boolean ascii(byte[] bytes, int offset, String value) {
        if (offset < 0 || offset > bytes.length - value.length()) return false;
        for (int i = 0; i < value.length(); i++) {
            if ((bytes[offset + i] & 255) != value.charAt(i)) return false;
        }
        return true;
    }

    private static String formatBytes(long bytes) {
        if (bytes < 1024) return bytes + " Б";
        double value = bytes;
        String[] units = {"КБ", "МБ", "ГБ", "ТБ"};
        int index = -1;
        do {
            value /= 1024.0;
            index++;
        } while (value >= 1024.0 && index < units.length - 1);
        return String.format(Locale.US, "%.2f %s", value, units[index]);
    }
}