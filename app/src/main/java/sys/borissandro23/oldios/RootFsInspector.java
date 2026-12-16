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
    }

    public static Result inspect(File root) throws IOException {
        if (root == null || !root.isDirectory())
            throw new IOException("Каталог RootFS не найден: " + (root == null ? "null" : root.getAbsolutePath()));

        File canonicalRoot = root.getCanonicalFile();
        Counts counts = new Counts();
        Map<String, String> hfsLinks = readHfsLinks(canonicalRoot, counts);
        scan(canonicalRoot, canonicalRoot, counts);

        List<Check> checks = new ArrayList<>();
        String[] requiredDirs = {
            "System", "System/Library", "System/Library/Frameworks",
            "usr", "usr/lib", "bin", "sbin", "private"
        };
        List<String> missingDirs = new ArrayList<>();
        for (String p : requiredDirs) if (!new File(canonicalRoot, p).isDirectory()) missingDirs.add(p);
        File versionFile = resolveHfsPath(canonicalRoot,
            "System/Library/CoreServices/SystemVersion.plist", hfsLinks);
        boolean hasVersion = versionFile != null && versionFile.isFile();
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
        List<String> missingLibraries = new ArrayList<>();
        for (String[] lib : libraries) {
            File binary = frameworkBinary(canonicalRoot, lib[1], hfsLinks);
            if (binary != null && binary.isFile()) foundLibraries.add(lib[0]);
            else missingLibraries.add(lib[0]);
        }
        String libraryDetail = "Найдены: " + (foundLibraries.isEmpty() ? "нет" : join(foundLibraries)) +
            "; отсутствуют: " + (missingLibraries.isEmpty() ? "нет" : join(missingLibraries));
        String libraryStatus = missingLibraries.isEmpty() ? "OK" :
            (foundLibraries.isEmpty() ? "FAIL" : "WARNING");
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
            if (candidate != null && candidate.isFile()) foundBoot.add(item[0]);
            else missingBoot.add(item[0]);
        }
        String bootDetail = "Найдены: " + (foundBoot.isEmpty() ? "нет" : join(foundBoot)) +
            "; отсутствуют: " + (missingBoot.isEmpty() ? "нет" : join(missingBoot));
        String bootStatus = missingBoot.isEmpty() ? "OK" :
            (foundBoot.isEmpty() ? "FAIL" : "WARNING");
        checks.add(new Check("Boot components", bootStatus, bootDetail));

        StringBuilder report = new StringBuilder();
        report.append("ПРОВЕРКА ROOTFS iOS 6.1.3\n");
        report.append("Каталог: ").append(canonicalRoot.getAbsolutePath()).append("\n");
        report.append("Файлов: ").append(counts.files).append("; папок: ").append(counts.directories).append("\n");
        report.append("Mach-O: ").append(counts.machO).append("; ARM: ").append(counts.arm).append("\n");
        report.append("HFS symbolic links in manifest: ").append(counts.symlinks).append("\n\n");
        for (Check check : checks) {
            report.append(statusMark(check.status)).append(" ").append(check.name).append(": ")
                .append(check.status).append("\n  ").append(check.detail).append("\n");
        }
        report.append("\nОграничения проверки: анализируются извлечённые data fork. Resource fork, extended attributes, ");
        report.append("права доступа и семантика HFS-ссылок не восстанавливались. Наличие файла не доказывает, ");
        report.append("что он является исполняемым или что его зависимости совместимы с Android.");
        return new Result(checks, report.toString());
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

    /** Resolve HFS links inside the extracted image namespace, never the Android root. */
    private static File resolveHfsPath(File root, String relative, Map<String, String> links) {
        String path = relative;
        for (int depth = 0; depth < 40; depth++) {
            String[] parts = path.split("/");
            String prefix = "";
            boolean replaced = false;
            for (int i = 0; i < parts.length; i++) {
                prefix = prefix.isEmpty() ? parts[i] : prefix + "/" + parts[i];
                String target = links.get(prefix);
                if (target == null) continue;
                String parent = "";
                int slash = prefix.lastIndexOf('/');
                if (slash >= 0) parent = prefix.substring(0, slash);
                String resolvedTarget = normalizeLinkTarget(parent, target);
                if (resolvedTarget == null) return null;
                StringBuilder next = new StringBuilder(resolvedTarget);
                for (int j = i + 1; j < parts.length; j++) {
                    if (!parts[j].isEmpty()) {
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

    private static void scan(File root, File directory, Counts counts) throws IOException {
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
            if (".oldios-symlinks.tsv".equals(child.getName()) && child.getParentFile().equals(root))
                continue;
            if (child.isDirectory()) {
                counts.directories++;
                scan(root, child, counts);
            } else if (child.isFile()) {
                counts.files++;
                inspectMachO(child, counts);
            }
        }
    }

    private static void inspectMachO(File file, Counts counts) {
        try (RandomAccessFile in = new RandomAccessFile(file, "r")) {
            if (in.length() < 4) return;
            byte[] head = new byte[(int) Math.min(4096, in.length())];
            in.readFully(head);
            int magicBE = readIntBE(head, 0);
            if (magicBE == 0xcafebabe || magicBE == 0xcafebabf) {
                counts.machO++;
                if (head.length < 8) return;
                long n = readIntBE(head, 4) & 0xffffffffL;
                int entrySize = magicBE == 0xcafebabf ? 32 : 20;
                if (n > 64) n = 64;
                for (int i = 0; i < n; i++) {
                    int off = 8 + i * entrySize;
                    if (off + 8 > head.length) break;
                    countCpu(readIntBE(head, off), readIntBE(head, off + 4), counts);
                }
                return;
            }
            int magicLE = readIntLE(head, 0);
            if (magicLE == 0xfeedface || magicLE == 0xfeedfacf ||
                magicLE == 0xcefaedfe || magicLE == 0xcffaedfe) {
                counts.machO++;
                if (head.length >= 12) {
                    boolean little = magicLE == 0xfeedface || magicLE == 0xfeedfacf;
                    int cpu = little ? readIntLE(head, 4) : readIntBE(head, 4);
                    int subtype = little ? readIntLE(head, 8) : readIntBE(head, 8);
                    countCpu(cpu, subtype, counts);
                }
            }
        } catch (Exception e) {
            counts.unreadable++;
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
