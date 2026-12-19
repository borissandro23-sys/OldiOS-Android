package sys.borissandro23.oldios;

import java.io.File;
import java.io.FileInputStream;
import java.io.InputStreamReader;
import java.io.BufferedReader;
import java.io.RandomAccessFile;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Set;
import java.security.MessageDigest;

/** Read-only structural and Mach-O inventory for an extracted iOS RootFS. */
public final class RootFsInspector {
    private RootFsInspector() {}

    public static final class Check {
        public final String name;
        public final String status;
        public final String detail;
        Check(String name, String status, String detail) {
            this.name = name;
            this.status = status;
            this.detail = detail;
        }
    }

    public static final class Result {
        public final List<Check> checks;
        public final String report;
        Result(List<Check> checks, String report) {
            this.checks = checks;
            this.report = report;
        }
    }

    private static final class MachORecord {
        String path;
        String format;
        String architecture;
        String fileType;
        int ncmds;
        int sizeofcmds;
        boolean parsed;
        boolean encrypted;
        int cryptid;
        final List<String> dylibs = new ArrayList<>();
        final List<String> rpaths = new ArrayList<>();
        String error = "";
    }

    private static final class ExecutableAudit {
        String name;
        String requestedPath;
        String resolvedPath = "";
        String result;
        String magic = "";
        String architecture = "";
        String fileType = "";
        long size;
        String encryption = "LC_ENCRYPTION_INFO отсутствует";
    }

    private static final class LinkAudit {
        int relevant;
        int resolved;
        int inSharedCache;
        final List<String> cached = new ArrayList<>();
        final List<String> broken = new ArrayList<>();
    }

    private static final class SharedCacheAudit {
        File file;
        String status = "MISSING";
        String magic = "";
        String sha256 = "";
        String error = "";
        long size;
        long mappingCount;
        long imageCount;
        final Set<String> imagePaths = new HashSet<>();
    }

    private static final class Counts {
        long files;
        long directories;
        long machO;
        long arm;
        long armv6;
        long armv7;
        long armv7s;
        long arm64;
        long unreadable;
        long symlinks;
        final List<MachORecord> records = new ArrayList<>();
    }

    public static Result inspect(File root) throws IOException {
        if (root == null || !root.isDirectory())
            throw new IOException("Каталог RootFS не найден: " + (root == null ? "null" : root.getAbsolutePath()));

        File canonicalRoot = root.getCanonicalFile();
        Counts counts = new Counts();
        Map<String, String> hfsLinks = readHfsLinks(canonicalRoot, counts);
        scan(canonicalRoot, canonicalRoot, canonicalRoot, counts);
        SharedCacheAudit sharedCache = inspectDyldSharedCache(canonicalRoot);
        String libSystemCacheImageAudit = DyldSharedCacheImageInspector.inspect(
            sharedCache.file, "/usr/lib/libSystem.B.dylib");
        LinkAudit linkAudit = auditHfsLinks(canonicalRoot, hfsLinks, sharedCache);

        List<Check> checks = new ArrayList<>();
        String[] requiredDirs = {
            "System", "System/Library", "System/Library/Frameworks",
            "usr", "usr/lib", "bin", "sbin", "private"
        };
        List<String> missingDirs = new ArrayList<>();
        for (String p : requiredDirs) if (!new File(canonicalRoot, p).isDirectory()) missingDirs.add(p);
        File versionFile = resolveHfsPath(canonicalRoot,
            "System/Library/CoreServices/SystemVersion.plist", hfsLinks);
        boolean hasVersion = versionFile != null && versionFile.isFile() && versionFile.length() > 0;
        String systemDetail = "Каталогов проверено: " + requiredDirs.length +
            "; отсутствуют: " + (missingDirs.isEmpty() ? "нет" : join(missingDirs)) +
            "; SystemVersion.plist: " + (hasVersion ? "найден" : "не найден");
        checks.add(new Check("System files",
            missingDirs.isEmpty() && hasVersion ? "OK" : (missingDirs.size() < requiredDirs.length ? "WARNING" : "FAIL"),
            systemDetail));

        String machoDetail = "Файлов просмотрено: " + counts.files +
            "; Mach-O: " + counts.machO +
            "; ARM: " + counts.arm +
            " (ARMv6: " + counts.armv6 + ", ARMv7: " + counts.armv7 +
            ", ARMv7s: " + counts.armv7s + ", ARM64: " + counts.arm64 + ")" +
            "; ошибок чтения: " + counts.unreadable;
        String machoStatus = counts.armv7 > 0 ? "OK" :
            (counts.arm > 0 || counts.machO > 0 ? "WARNING" : "FAIL");
        checks.add(new Check("Mach-O / ARM", machoStatus, machoDetail));

        String[][] libraries = {
            {"libSystem.B.dylib", "usr/lib/libSystem.B.dylib"},
            {"Foundation", "System/Library/Frameworks/Foundation.framework/Foundation"},
            {"CoreFoundation", "System/Library/Frameworks/CoreFoundation.framework/CoreFoundation"},
            {"UIKit", "System/Library/Frameworks/UIKit.framework/UIKit"},
            {"QuartzCore", "System/Library/Frameworks/QuartzCore.framework/QuartzCore"},
            {"IOKit", "System/Library/Frameworks/IOKit.framework/IOKit"}
        };
        List<String> foundLibraries = new ArrayList<>();
        List<String> cachedLibraries = new ArrayList<>();
        List<String> missingLibraries = new ArrayList<>();
        for (String[] lib : libraries) {
            File binary = frameworkBinary(canonicalRoot, lib[1], hfsLinks);
            if (binary != null && binary.isFile() && binary.length() > 0) {
                foundLibraries.add(lib[0]);
            } else if (isFrameworkImageInCache(lib[1], sharedCache)) {
                cachedLibraries.add(lib[0]);
            } else {
                missingLibraries.add(lib[0]);
            }
        }
        String libraryDetail = "На диске: " + (foundLibraries.isEmpty() ? "нет" : join(foundLibraries)) +
            "; в dyld shared cache: " + (cachedLibraries.isEmpty() ? "нет" : join(cachedLibraries)) +
            "; отсутствуют: " + (missingLibraries.isEmpty() ? "нет" : join(missingLibraries));
        String libraryStatus = missingLibraries.isEmpty() ? "OK" :
            (foundLibraries.isEmpty() && cachedLibraries.isEmpty() ? "FAIL" : "WARNING");
        checks.add(new Check("Dynamic libraries", libraryStatus, libraryDetail));

        String[][] boot = {
            {"launchd", "sbin/launchd"},
            {"dyld", "usr/lib/dyld"},
            {"SpringBoard", "System/Library/CoreServices/SpringBoard.app/SpringBoard"}
        };
        List<String> foundBoot = new ArrayList<>();
        List<String> missingBoot = new ArrayList<>();
        for (String[] item : boot) {
            File candidate = resolveHfsPath(canonicalRoot, item[1], hfsLinks);
            if (candidate != null && candidate.isFile() && candidate.length() > 0) foundBoot.add(item[0]);
            else missingBoot.add(item[0]);
        }
        String bootDetail = "Найдены: " + (foundBoot.isEmpty() ? "нет" : join(foundBoot)) +
            "; отсутствуют: " + (missingBoot.isEmpty() ? "нет" : join(missingBoot));
        String bootStatus = missingBoot.isEmpty() ? "OK" :
            (foundBoot.isEmpty() ? "FAIL" : "WARNING");
        checks.add(new Check("Boot components", bootStatus, bootDetail));

        String[][] executableTargets = {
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
        List<ExecutableAudit> executableAudits = new ArrayList<>();
        int validExecutables = 0;
        for (String[] target : executableTargets) {
            ExecutableAudit audit = auditExecutable(canonicalRoot, target[0], target[1], hfsLinks, sharedCache);
            executableAudits.add(audit);
            if ("MACH-O".equals(audit.result)) validExecutables++;
        }
        String executableStatus = validExecutables == executableTargets.length ? "OK" :
            (validExecutables > 0 ? "WARNING" : "FAIL");
        checks.add(new Check("Executable audit", executableStatus,
            "Mach-O: " + validExecutables + "/" + executableTargets.length +
            "; проверены launchd, dyld, SpringBoard, IOKit, System, libSystem, CoreFoundation, UIKit, QuartzCore"));

        StringBuilder report = new StringBuilder();
        report.append("ПРОВЕРКА ROOTFS iOS 6.1.3\n");
        report.append("Каталог: ").append(canonicalRoot.getAbsolutePath()).append("\n");
        report.append("Файлов: ").append(counts.files).append("; папок: ").append(counts.directories).append("\n");
        report.append("Mach-O: ").append(counts.machO).append("; ARM: ").append(counts.arm).append("\n");
        report.append("HFS symbolic links in manifest: ").append(counts.symlinks).append("\\n\\n");
        report.append("DYLD SHARED CACHE AUDIT").append('\n');
        report.append("Путь: ").append(sharedCache.file == null ? "System/Library/Caches/com.apple.dyld/dyld_shared_cache_armv7" :
            root.toURI().relativize(sharedCache.file.toURI()).getPath()).append('\n');
        report.append("Статус: ").append(sharedCache.status).append("; размер: ")
            .append(sharedCache.size).append(" bytes; magic: ")
            .append(sharedCache.magic.isEmpty() ? "нет" : sharedCache.magic).append('\n');
        if (sharedCache.status.equals("OK")) {
            report.append("Mappings: ").append(sharedCache.mappingCount)
                .append("; images: ").append(sharedCache.imageCount)
                .append("; путей загружено: ").append(sharedCache.imagePaths.size()).append('\n');
            report.append("SHA-256: ").append(sharedCache.sha256).append('\n');
        }
        if (!sharedCache.error.isEmpty()) report.append("Ошибка: ").append(sharedCache.error).append('\n');
        report.append(libSystemCacheImageAudit).append('\\n');
        report.append("HFS SYMBOLIC LINK AUDIT").append('\n');
        report.append("Всего в manifest: ").append(counts.symlinks)
            .append("; системных проверено: ").append(linkAudit.relevant)
            .append("; на диске: ").append(linkAudit.resolved)
            .append("; в shared cache: ").append(linkAudit.inSharedCache)
            .append("; отсутствуют: ").append(linkAudit.broken.size()).append('\n');
        for (String item : linkAudit.cached) report.append("- IN_SHARED_CACHE: ").append(item).append('\n');
        if (linkAudit.broken.isEmpty()) report.append("Неразрешённых системных ссылок нет.").append('\n');
        else for (String item : linkAudit.broken) report.append("- MISSING: ").append(item).append('\n');
        appendCriticalForkManifestAudit(report, canonicalRoot);
        report.append("EXECUTABLE AUDIT\\n");
        for (ExecutableAudit a : executableAudits) {
            report.append("- ").append(a.name).append(": ").append(a.result).append("\\n");
            report.append("  Requested: ").append(a.requestedPath).append("\\n");
            report.append("  Resolved: ").append(a.resolvedPath.isEmpty() ? "нет" : a.resolvedPath).append("\\n");
            report.append("  Size: ").append(a.size).append(" bytes; magic: ").append(a.magic).append("\\n");
            if (!a.architecture.isEmpty()) report.append("  ").append(a.architecture).append("; ").append(a.fileType).append("\\n");
            report.append("  Encryption: ").append(a.encryption).append("\\n");
        }
        report.append("\\n");
        report.append("MACH-O INVENTORY / LOAD COMMANDS\\n");
        if (counts.records.isEmpty()) report.append("Mach-O headers not parsed.\\n");
        for (MachORecord m : counts.records) {
            report.append("- ").append(m.path).append("\\n");
            report.append("  ").append(m.format).append("; ").append(m.architecture)
                .append("; ").append(m.fileType).append("; ncmds=").append(m.ncmds)
                .append("; sizeofcmds=").append(m.sizeofcmds).append("\\n");
            report.append("  LC_ENCRYPTION_INFO: ").append(m.encrypted ? "cryptid=" + m.cryptid : "нет").append("\\n");
            for (String dep : m.dylibs) report.append("  DYLIB: ").append(dep).append("\\n");
            for (String rp : m.rpaths) report.append("  RPATH: ").append(rp).append("\\n");
            if (!m.error.isEmpty()) report.append("  PARSE WARNING: ").append(m.error).append("\\n");
        }
        report.append("\\n");
        for (Check check : checks) {
            report.append(statusMark(check.status)).append(" ").append(check.name).append(": ")
                .append(check.status).append("\n  ").append(check.detail).append("\n");
        }
        report.append("\nОграничения проверки: анализируются извлечённые data fork. Resource fork, extended attributes, ");
        report.append("права доступа не восстанавливаются. HFS-ссылки разрешаются виртуально по manifest, реальные ссылки Android не создаются. Наличие файла не доказывает, ");
        report.append("что он является исполняемым или что его зависимости совместимы с Android.");
        return new Result(checks, report.toString());
    }

    private static void appendCriticalForkManifestAudit(StringBuilder report, File root) {
        report.append("HFSX CRITICAL DATA FORK / EXTENTS AUDIT\n");
        File manifest = new File(root, ".oldios-critical-forks.tsv");
        if (!manifest.isFile()) {
            report.append("Manifest: отсутствует; повторите извлечение на версии с поддержкой аудита.\n");
            return;
        }
        Map<String, String[]> records = new HashMap<>();
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                new FileInputStream(manifest), java.nio.charset.StandardCharsets.US_ASCII))) {
            String line;
            boolean header = true;
            while ((line = reader.readLine()) != null) {
                if (header) { header = false; continue; }
                String[] fields = line.split("\\t", -1);
                if (fields.length != 7) continue;
                try {
                    String path = new String(android.util.Base64.decode(fields[0],
                        android.util.Base64.DEFAULT), java.nio.charset.StandardCharsets.UTF_8);
                    if (!path.isEmpty() && !path.startsWith("/") && !path.contains("../"))
                        records.put(path, fields);
                } catch (IllegalArgumentException ignored) { }
            }
        } catch (IOException e) {
            report.append("Manifest read error: ").append(e.getClass().getSimpleName())
                .append(": ").append(e.getMessage()).append('\n');
            return;
        }
        String[] names = {"launchd", "dyld", "SpringBoard", "IOKit", "System",
            "libSystem.B.dylib", "CoreFoundation", "UIKit", "QuartzCore"};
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
        int catalogFound = 0, catalogZero = 0, sizeOk = 0, mismatch = 0;
        for (int i = 0; i < targets.length; i++) {
            String[] fields = records.get(targets[i]);
            report.append("- ").append(names[i]).append(": ");
            if (fields == null) {
                report.append("NOT_IN_CATALOG; path=").append(targets[i]).append('\n');
                continue;
            }
            catalogFound++;
            long logical = parseLong(fields[3], -1L);
            File extracted = new File(root, targets[i].replace('/', File.separatorChar));
            boolean exists = extracted.isFile();
            long actual = exists ? extracted.length() : -1L;
            String status = !exists || logical < 0 || actual != logical ? "EXTRACTION_MISMATCH" :
                (logical == 0 ? "CATALOG_ZERO" : "SIZE_OK");
            if ("CATALOG_ZERO".equals(status)) catalogZero++;
            else if ("SIZE_OK".equals(status)) sizeOk++;
            else mismatch++;
            report.append(status).append("; CNID=").append(fields[1])
                .append("; parentCNID=").append(fields[2])
                .append("; Catalog logicalSize=").append(logical)
                .append("; totalBlocks=").append(fields[4])
                .append("; inlineExtents=").append(fields[5])
                .append("; resolvedExtents=").append(fields[6])
                .append("; extracted=").append(exists ? actual + " bytes" : "MISSING");
            if (exists && actual > 0) {
                try { report.append("; SHA-256=").append(sha256(extracted)); }
                catch (Exception e) { report.append("; SHA-256=ERROR"); }
            }
            report.append('\n');
        }
        report.append("Итого: Catalog=").append(catalogFound).append('/').append(targets.length)
            .append("; Catalog zero=").append(catalogZero).append("; size OK=").append(sizeOk)
            .append("; extraction mismatch=").append(mismatch).append('\n');
        report.append("CATALOG_ZERO: исходный logicalSize равен нулю; EXTRACTION_MISMATCH: ")
            .append("размер извлечённого файла не совпадает с Catalog.\n");
    }

    private static long parseLong(String value, long fallback) {
        try { return Long.parseLong(value); }
        catch (NumberFormatException e) { return fallback; }
    }

    private static ExecutableAudit auditExecutable(File root, String name, String relative,
                                                       Map<String, String> links, SharedCacheAudit cache) {
        ExecutableAudit a = new ExecutableAudit();
        a.name = name;
        a.requestedPath = relative;
        File file = resolveHfsPath(root, relative, links);
        if (file == null || !file.isFile()) {
            String cachePath = "/" + relative;
            if (cache.imagePaths.contains(cachePath) || isFrameworkImageInCache(relative, cache)) {
                a.result = "IN_SHARED_CACHE";
                a.resolvedPath = cachePath;
            } else {
                a.result = "MISSING";
            }
            return a;
        }
        try {
            a.resolvedPath = root.toURI().relativize(file.toURI()).getPath();
            a.size = file.length();
            if (a.size < 4) {
                a.result = a.size == 0 ? "EMPTY" : "TOO_SHORT";
                return a;
            }
            try (RandomAccessFile in = new RandomAccessFile(file, "r")) {
                int magic = readIntBEAt(in, 0);
                a.magic = String.format(Locale.US, "0x%08X", magic);
                MachORecord parsed = parseTargetMachO(in, a.resolvedPath);
                if (parsed == null) {
                    a.result = "NOT_MACH_O_OR_NO_SUPPORTED_ARM_SLICE";
                    return a;
                }
                a.result = parsed.error.isEmpty() ? "MACH-O" : "MACH-O_HEADER_WARNING";
                a.architecture = parsed.architecture;
                a.fileType = parsed.fileType;
                a.encryption = parsed.encrypted ? "cryptid=" + parsed.cryptid +
                    (parsed.cryptid == 0 ? " (not encrypted)" : " (encrypted)") :
                    "LC_ENCRYPTION_INFO отсутствует";
            }
        } catch (Exception e) {
            a.result = "READ_ERROR: " + e.getClass().getSimpleName();
        }
        return a;
    }

    /** Select an ARM slice from FAT/FAT64 images before parsing its Mach-O header. */
    private static MachORecord parseTargetMachO(RandomAccessFile in, String path) throws IOException {
        long length = in.length();
        if (length < 4) return null;
        int magic = readIntBEAt(in, 0);
        if (magic != 0xcafebabe && magic != 0xcafebabf)
            return parseMachOSlice(in, 0, length, path);

        if (length < 8) return null;
        long count = readUInt32BE(in, 4);
        int entrySize = magic == 0xcafebabf ? 32 : 20;
        if (count == 0 || count > 64 || 8L + count * entrySize > length) return null;

        long bestOffset = -1;
        long bestSize = 0;
        int bestScore = 0;
        for (int i = 0; i < count; i++) {
            long entry = 8L + (long)i * entrySize;
            int cpu = readIntBEAt(in, entry);
            int subtype = readIntBEAt(in, entry + 4) & 0x00ffffff;
            long offset = magic == 0xcafebabf ? readInt64BEAt(in, entry + 8) :
                readUInt32BE(in, entry + 8);
            long size = magic == 0xcafebabf ? readInt64BEAt(in, entry + 16) :
                readUInt32BE(in, entry + 12);
            int score = cpu == 12 && subtype == 9 ? 3 :
                (cpu == 12 && subtype == 6 ? 2 : (cpu == 12 && subtype == 11 ? 1 : 0));
            if (score > bestScore && offset >= 0 && size >= 28 &&
                offset <= length && size <= length - offset) {
                bestScore = score;
                bestOffset = offset;
                bestSize = size;
            }
        }
        if (bestOffset < 0) return null;
        return parseMachOSlice(in, bestOffset, bestSize, path + " [ARM FAT slice]");
    }

    private static File frameworkBinary(File root, String relative, Map<String, String> links) {
        File direct = resolveHfsPath(root, relative, links);
        if (direct != null && direct.isFile()) return direct;
        int slash = relative.lastIndexOf('/');
        if (slash < 0) return null;
        String framework = relative.substring(0, slash);
        String name = relative.substring(slash + 1);
        File versioned = resolveHfsPath(root, framework + "/Versions/A/" + name, links);
        if (versioned != null && versioned.isFile()) return versioned;
        File current = resolveHfsPath(root, framework + "/Versions/Current/" + name, links);
        return current != null && current.isFile() ? current : null;
    }

    private static Map<String, String> readHfsLinks(File root, Counts counts) throws IOException {
        Map<String, String> links = new HashMap<>();
        File manifest = new File(root, ".oldios-symlinks.tsv");
        if (!manifest.isFile()) return links;
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                new FileInputStream(manifest), java.nio.charset.StandardCharsets.US_ASCII))) {
            String line;
            while ((line = reader.readLine()) != null) {
                int tab = line.indexOf('\t');
                if (tab <= 0 || tab == line.length() - 1) continue;
                try {
                    String linkPath = new String(android.util.Base64.decode(
                        line.substring(0, tab), android.util.Base64.DEFAULT),
                        java.nio.charset.StandardCharsets.UTF_8);
                    String target = new String(android.util.Base64.decode(
                        line.substring(tab + 1), android.util.Base64.DEFAULT),
                        java.nio.charset.StandardCharsets.UTF_8);
                    if (!linkPath.isEmpty() && !target.isEmpty() &&
                        !linkPath.startsWith("/") && !linkPath.contains("\\") &&
                        !linkPath.contains("../")) {
                        links.put(linkPath, target);
                    }
                } catch (IllegalArgumentException ignored) {
                    // Ignore malformed metadata entries; never treat them as paths.
                }
            }
        }
        counts.symlinks = links.size();
        return links;
    }

    /** Parse the legacy iOS 6 dyld cache header and its dyld_cache_image_info table. */
    private static SharedCacheAudit inspectDyldSharedCache(File root) {
        SharedCacheAudit audit = new SharedCacheAudit();
        File cache = new File(root, "System/Library/Caches/com.apple.dyld/dyld_shared_cache_armv7");
        audit.file = cache;
        if (!cache.isFile()) return audit;
        audit.size = cache.length();
        try (RandomAccessFile in = new RandomAccessFile(cache, "r")) {
            if (in.length() < 112) throw new IOException("Файл короче legacy dyld_cache_header (112 bytes).");
            audit.magic = readAsciiAt(in, 0, 16);
            if (!audit.magic.startsWith("dyld_v1") || !audit.magic.contains("armv7"))
                throw new IOException("Ожидался dyld_v1 armv7, получено: " + audit.magic);

            // iOS 6 legacy header: mappingOffset/count at 16/20, imagesOffset/count at 24/28.
            long mappingOffset = readUIntAt(in, 16, true);
            audit.mappingCount = readUIntAt(in, 20, true);
            long imagesOffset = readUIntAt(in, 24, true);
            audit.imageCount = readUIntAt(in, 28, true);
            if (audit.mappingCount == 0 || audit.mappingCount > 64 ||
                mappingOffset > in.length() || audit.mappingCount * 32L > in.length() - mappingOffset)
                throw new IOException("Некорректная таблица mappings.");
            if (audit.imageCount == 0 || audit.imageCount > 10000 ||
                imagesOffset > in.length() || audit.imageCount * 32L > in.length() - imagesOffset)
                throw new IOException("Некорректная таблица images.");

            for (long i = 0; i < audit.imageCount; i++) {
                long entry = imagesOffset + i * 32L;
                long pathOffset = readUIntAt(in, entry + 24, true);
                if (pathOffset <= 0 || pathOffset >= in.length())
                    throw new IOException("Image #" + i + " содержит pathFileOffset вне файла.");
                String imagePath = readCStringAt(in, pathOffset, 4096);
                if (imagePath.isEmpty() || imagePath.charAt(0) != '/')
                    throw new IOException("Image #" + i + " содержит некорректный абсолютный путь.");
                audit.imagePaths.add(imagePath);
            }
            audit.sha256 = sha256(cache);
            audit.status = "OK";
        } catch (Exception e) {
            audit.status = "WARNING";
            audit.error = e.getClass().getSimpleName() + ": " + e.getMessage();
        }
        return audit;
    }

    private static boolean isFrameworkImageInCache(String relative, SharedCacheAudit cache) {
        if (cache == null || !"OK".equals(cache.status)) return false;
        String normalized = relative.startsWith("/") ? relative : "/" + relative;
        if (cache.imagePaths.contains(normalized)) return true;

        // Accept both the framework's public symlink path and its resolved
        // Versions/A|B|Current binary path. Do not append Versions/A twice.
        int frameworkEnd = normalized.indexOf(".framework/");
        if (frameworkEnd < 0) return false;
        String frameworkRoot = normalized.substring(0, frameworkEnd + ".framework".length());
        String name = normalized.substring(normalized.lastIndexOf('/') + 1);
        return cache.imagePaths.contains(frameworkRoot + "/" + name) ||
            cache.imagePaths.contains(frameworkRoot + "/Versions/A/" + name) ||
            cache.imagePaths.contains(frameworkRoot + "/Versions/B/" + name) ||
            cache.imagePaths.contains(frameworkRoot + "/Versions/Current/" + name);
    }

    private static String readAsciiAt(RandomAccessFile in, long offset, int length) throws IOException {
        byte[] bytes = new byte[length];
        in.seek(offset);
        in.readFully(bytes);
        int end = 0;
        while (end < bytes.length && bytes[end] != 0) end++;
        return new String(bytes, 0, end, java.nio.charset.StandardCharsets.US_ASCII).trim();
    }

    private static String readCStringAt(RandomAccessFile in, long offset, int limit) throws IOException {
        StringBuilder value = new StringBuilder();
        in.seek(offset);
        for (int i = 0; i < limit && in.getFilePointer() < in.length(); i++) {
            int b = in.read();
            if (b < 0 || b == 0) break;
            value.append((char)b);
        }
        return value.toString();
    }

    private static String sha256(File file) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] buffer = new byte[64 * 1024];
        try (java.io.FileInputStream input = new java.io.FileInputStream(file)) {
            int count;
            while ((count = input.read(buffer)) != -1) digest.update(buffer, 0, count);
        }
        StringBuilder out = new StringBuilder(64);
        for (byte b : digest.digest()) out.append(String.format(Locale.US, "%02x", b & 255));
        return out.toString();
    }

    /** Audit the same system-link families selected by DMG_Symlink_Finder. */
    private static LinkAudit auditHfsLinks(File root, Map<String, String> links, SharedCacheAudit cache) {
        LinkAudit audit = new LinkAudit();
        for (Map.Entry<String, String> entry : links.entrySet()) {
            String linkPath = entry.getKey();
            String target = entry.getValue();
            File resolved = resolveHfsPath(root, linkPath, links);
            String resolvedPath = resolved == null ? null :
                root.toURI().relativize(resolved.toURI()).getPath();
            if (!isRelevantHfsLink(linkPath, resolvedPath)) continue;
            audit.relevant++;
            if (resolved != null && resolved.exists()) {
                audit.resolved++;
            } else if (resolvedPath != null && cache.imagePaths.contains("/" + resolvedPath)) {
                audit.inSharedCache++;
                audit.cached.add(linkPath + " -> " + target + " [cache image: /" + resolvedPath + "]");
            } else {
                String reason = resolved == null ? "cycle-or-outside-root" :
                    "missing-target";
                audit.broken.add(linkPath + " -> " + target + " [resolved: " +
                    (resolvedPath == null ? "<unresolved>" : resolvedPath) +
                    "; reason: " + reason + "]");
            }
        }
        java.util.Collections.sort(audit.cached);
        java.util.Collections.sort(audit.broken);
        return audit;
    }

    private static boolean isRelevantHfsLink(String linkPath, String resolvedPath) {
        String[] prefixes = {
            "System/Library/Frameworks/",
            "System/Library/PrivateFrameworks/",
            "usr/lib/",
            "System/Library/Filesystems/",
            "sbin/"
        };
        for (String prefix : prefixes) {
            if (linkPath.startsWith(prefix) ||
                (resolvedPath != null && resolvedPath.startsWith(prefix))) return true;
        }
        return false;
    }

    /** Resolve HFS links inside the extracted image namespace, detecting loops. */
    private static File resolveHfsPath(File root, String relative, Map<String, String> links) {
        return resolveHfsPath(root, relative, links, new java.util.HashSet<String>());
    }

    private static File resolveHfsPath(File root, String relative, Map<String, String> links,
                                        java.util.Set<String> visited) {
        String path = relative;
        for (int depth = 0; depth < 40; depth++) {
            String[] parts = path.split("/");
            String prefix = "";
            boolean replaced = false;
            for (int i = 0; i < parts.length; i++) {
                if (parts[i].isEmpty() || ".".equals(parts[i])) continue;
                prefix = prefix.isEmpty() ? parts[i] : prefix + "/" + parts[i];
                String target = links.get(prefix);
                if (target == null) continue;
                if (!visited.add(prefix)) return null;
                String parent = "";
                int slash = prefix.lastIndexOf('/');
                if (slash >= 0) parent = prefix.substring(0, slash);
                String resolvedTarget = normalizeLinkTarget(parent, target);
                if (resolvedTarget == null) return null;
                StringBuilder next = new StringBuilder(resolvedTarget);
                for (int j = i + 1; j < parts.length; j++) {
                    if (!parts[j].isEmpty() && !".".equals(parts[j])) {
                        if (next.length() > 0) next.append('/');
                        next.append(parts[j]);
                    }
                }
                path = next.toString();
                replaced = true;
                break;
            }
            if (!replaced) {
                try {
                    File candidate = new File(root, path).getCanonicalFile();
                    String rootPath = root.getCanonicalPath() + File.separator;
                    return candidate.getPath().startsWith(rootPath) ? candidate : null;
                } catch (IOException e) {
                    return null;
                }
            }
        }
        return null;
    }

    private static String normalizeLinkTarget(String parent, String target) {
        String combined = target.startsWith("/") ? target.substring(1) :
            (parent.isEmpty() ? target : parent + "/" + target);
        List<String> stack = new ArrayList<>();
        for (String part : combined.split("/")) {
            if (part.isEmpty() || ".".equals(part)) continue;
            if ("..".equals(part)) {
                if (stack.isEmpty()) return null;
                stack.remove(stack.size() - 1);
            } else {
                stack.add(part);
            }
        }
        StringBuilder normalized = new StringBuilder();
        for (String part : stack) {
            if (normalized.length() > 0) normalized.append('/');
            normalized.append(part);
        }
        return normalized.toString();
    }

    private static void scan(File root, File directory, File current, Counts counts) throws IOException {
        File[] children = directory.listFiles();
        if (children == null) {
            counts.unreadable++;
            return;
        }
        for (File child : children) {
            String canonical;
            try { canonical = child.getCanonicalPath(); }
            catch (IOException e) { counts.unreadable++; continue; }
            if (!canonical.startsWith(root.getPath() + File.separator)) continue;
            if (child.getParentFile().equals(root) && child.getName().startsWith(".oldios-") &&
                child.getName().endsWith(".tsv")) continue;
            String relative = root.toURI().relativize(child.toURI()).getPath();
            if (child.isDirectory()) {
                counts.directories++;
                scan(root, child, child, counts);
            } else if (child.isFile()) {
                counts.files++;
                inspectMachO(child, relative, counts);
            }
        }
    }

    private static void inspectMachO(File file, String path, Counts counts) {
        try (RandomAccessFile in = new RandomAccessFile(file, "r")) {
            if (in.length() < 4) return;
            int magic = readIntBEAt(in, 0);
            if (magic == 0xcafebabe || magic == 0xcafebabf) {
                counts.machO++;
                int n = (int)Math.min(64, readUInt32BE(in, 4));
                int entrySize = magic == 0xcafebabf ? 32 : 20;
                for (int i = 0; i < n; i++) {
                    long entry = 8L + (long)i * entrySize;
                    if (entry + entrySize > in.length()) break;
                    int cpu = readIntBEAt(in, entry);
                    int subtype = readIntBEAt(in, entry + 4);
                    long offset = magic == 0xcafebabf ? readInt64BEAt(in, entry + 8) : readUInt32BE(in, entry + 8);
                    long size = magic == 0xcafebabf ? readInt64BEAt(in, entry + 16) : readUInt32BE(in, entry + 12);
                    countCpu(cpu, subtype, counts);
                    if (offset >= 0 && size >= 28 && offset <= in.length() - size) {
                        MachORecord record = parseMachOSlice(in, offset, size, path + " [fat slice " + i + "]");
                        counts.records.add(record);
                    }
                }
                return;
            }
            MachORecord record = parseMachOSlice(in, 0, in.length(), path);
            if (record != null) {
                counts.machO++;
                boolean little = magic == 0xcefaedfe || magic == 0xcffaedfe;
                int cpu = readIntAt(in, 4, little);
                int subtype = readIntAt(in, 8, little);
                countCpu(cpu, subtype, counts);
                counts.records.add(record);
            }
        } catch (Exception e) {
            counts.unreadable++;
        }
    }

    private static MachORecord parseMachOSlice(RandomAccessFile in, long base, long size, String path) throws IOException {
        if (size < 28) return null;
        int raw = readIntBEAt(in, base);
        boolean little = raw == 0xcefaedfe || raw == 0xcffaedfe;
        boolean is64 = raw == 0xfeedfacf || raw == 0xcffaedfe;
        if (!(raw == 0xfeedface || raw == 0xfeedfacf || raw == 0xcefaedfe || raw == 0xcffaedfe))
            return null;
        int headerSize = is64 ? 32 : 28;
        if (size < headerSize) return null;
        int cpu = readIntAt(in, base + 4, little);
        int subtype = readIntAt(in, base + 8, little);
        int filetype = readIntAt(in, base + 12, little);
        long ncmds = readUIntAt(in, base + 16, little);
        long sizeofcmds = readUIntAt(in, base + 20, little);
        MachORecord r = new MachORecord();
        r.path = path;
        r.format = is64 ? (little ? "Mach-O 64 LE" : "Mach-O 64 BE") :
            (little ? "Mach-O 32 LE" : "Mach-O 32 BE");
        r.architecture = cpuName(cpu, subtype);
        r.fileType = fileTypeName(filetype);
        r.ncmds = (int)Math.min(ncmds, Integer.MAX_VALUE);
        r.sizeofcmds = (int)Math.min(sizeofcmds, Integer.MAX_VALUE);
        long commandStart = base + headerSize;
        long commandEnd = commandStart + sizeofcmds;
        if (ncmds > 4096 || sizeofcmds > size - headerSize || commandEnd < commandStart) {
            r.error = "некорректные границы load commands";
            return r;
        }
        for (int i = 0; i < ncmds; i++) {
            if (commandStart + 8 > commandEnd) { r.error = "обрезанный load command"; break; }
            int cmd = readIntAt(in, commandStart, little);
            long cmdsize = readUIntAt(in, commandStart + 4, little);
            if (cmdsize < 8 || cmdsize > commandEnd - commandStart) {
                r.error = "некорректный cmdsize";
                break;
            }
            int baseCmd = cmd & 0x7fffffff;
            if (baseCmd == 0x0c || baseCmd == 0x18 || baseCmd == 0x1f || baseCmd == 0x23) {
                if (cmdsize >= 24) {
                    long nameOffset = readUIntAt(in, commandStart + 8, little);
                    String name = readCString(in, commandStart + nameOffset, commandStart + cmdsize);
                    if (!name.isEmpty()) r.dylibs.add(name);
                }
            } else if (baseCmd == 0x1c && cmdsize >= 12) {
                long nameOffset = readUIntAt(in, commandStart + 8, little);
                String name = readCString(in, commandStart + nameOffset, commandStart + cmdsize);
                if (!name.isEmpty()) r.rpaths.add(name);
            } else if ((cmd == 0x21 || cmd == 0x2c) && cmdsize >= 20) {
                r.encrypted = true;
                r.cryptid = readIntAt(in, commandStart + 16, little);
            }
            commandStart += cmdsize;
        }
        r.parsed = r.error.isEmpty();
        return r;
    }

    private static String readCString(RandomAccessFile in, long start, long end) throws IOException {
        if (start < 0 || start >= end || end - start > 65536) return "";
        StringBuilder b = new StringBuilder();
        in.seek(start);
        for (long p = start; p < end && b.length() < 4096; p++) {
            int v = in.read();
            if (v < 0) break;
            if (v == 0) break;
            b.append((char)v);
        }
        return b.toString();
    }

    private static int readIntAt(RandomAccessFile in, long p, boolean little) throws IOException {
        in.seek(p);
        int a=in.read(), b=in.read(), c=in.read(), d=in.read();
        if ((a|b|c|d) < 0) throw new IOException("EOF");
        return little ? (d<<24)|(c<<16)|(b<<8)|a : (a<<24)|(b<<16)|(c<<8)|d;
    }
    private static long readUIntAt(RandomAccessFile in, long p, boolean little) throws IOException {
        in.seek(p); return readIntAt(in,p,little) & 0xffffffffL;
    }
    private static int readIntBEAt(RandomAccessFile in, long p) throws IOException {
        in.seek(p); return readIntAt(in,p,false);
    }
    private static long readUInt32BE(RandomAccessFile in, long p) throws IOException {
        return readIntBEAt(in,p) & 0xffffffffL;
    }
    private static long readInt64BEAt(RandomAccessFile in, long p) throws IOException {
        in.seek(p); long hi=readUInt32BE(in,p); long lo=readUInt32BE(in,p+4);
        return (hi<<32)|lo;
    }
    private static String cpuName(int cpu, int subtype) {
        if (cpu == 12) {
            int sub=subtype & 0x00ffffff;
            return sub==6 ? "ARMv6" : sub==9 ? "ARMv7" : sub==11 ? "ARMv7s" : "ARM";
        }
        if (cpu == 0x0100000c) return "ARM64";
        if (cpu == 7) return "x86";
        if (cpu == 0x01000007) return "x86_64";
        return "CPU 0x" + Integer.toHexString(cpu);
    }
    private static String fileTypeName(int t) {
        switch(t) {
            case 1: return "MH_OBJECT";
            case 2: return "MH_EXECUTE";
            case 6: return "MH_DYLIB";
            case 8: return "MH_BUNDLE";
            default: return "MH_FILETYPE_" + t;
        }
    }

    private static void countCpu(int cpu, int subtype, Counts c) {
        if (cpu == 12) {
            c.arm++;
            int sub = subtype & 0x00ffffff;
            if (sub == 6) c.armv6++;
            else if (sub == 9) c.armv7++;
            else if (sub == 11) c.armv7s++;
        } else if (cpu == 0x0100000c) c.arm64++;
    }

    private static int readIntLE(byte[] b, int o) {
        return (b[o] & 255) | ((b[o + 1] & 255) << 8) |
            ((b[o + 2] & 255) << 16) | (b[o + 3] << 24);
    }

    private static int readIntBE(byte[] b, int o) {
        return ((b[o] & 255) << 24) | ((b[o + 1] & 255) << 16) |
            ((b[o + 2] & 255) << 8) | (b[o + 3] & 255);
    }

    private static String join(List<String> values) {
        StringBuilder out = new StringBuilder();
        for (String value : values) {
            if (out.length() > 0) out.append(", ");
            out.append(value);
        }
        return out.toString();
    }

    private static String statusMark(String status) {
        if ("OK".equals(status)) return "✓";
        if ("WARNING".equals(status)) return "!";
        return "✕";
    }
}
