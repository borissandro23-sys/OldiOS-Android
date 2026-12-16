package sys.borissandro23.oldios;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

public final class KernelCompatibility {
    private KernelCompatibility() {}

    public static String inspect() {
        StringBuilder out = new StringBuilder();
        out.append("KERNEL FEATURE AUDIT\\n");

        boolean binder = existsAny("/dev/binder", "/dev/binderfs", "/dev/hwbinder");
        boolean ashmem = existsAny("/dev/ashmem", "/dev/ashmem_linux");
        boolean namespaces = checkNamespaces();
        CgroupResult cgroups = checkCgroups();

        out.append("Binder: ").append(mark(binder))
            .append(binder ? " обнаружен" : " не обнаружен").append('\\n');
        out.append("Namespaces: ").append(mark(namespaces))
            .append(namespaces ? " доступны" : " не подтверждены").append('\\n');
        out.append("Cgroups: ").append(mark(cgroups.available))
            .append(cgroups.detail).append('\\n');
        out.append("Ashmem: ").append(ashmem ? "✓ обнаружен" : "! не обнаружен / может быть заменён другим механизмом").append('\\n');
        out.append("Проверка основана на доступности узлов и procfs; она не подтверждает конфигурацию runtime.");
        return out.toString();
    }

    private static boolean existsAny(String... paths) {
        for (String path : paths) {
            try { if (new File(path).exists()) return true; }
            catch (Exception ignored) {}
        }
        return false;
    }

    private static boolean checkNamespaces() {
        String[] names = {"mnt", "pid", "net", "ipc", "uts"};
        int found = 0;
        for (String name : names) {
            try {
                if (new File("/proc/self/ns/" + name).exists()) found++;
            } catch (Exception ignored) {}
        }
        return found == names.length;
    }

    private static CgroupResult checkCgroups() {
        File proc = new File("/proc/cgroups");
        if (!proc.isFile() || !proc.canRead()) {
            return new CgroupResult(false, " /proc/cgroups недоступен");
        }
        int enabled = 0;
        int seen = 0;
        try (BufferedReader reader = new BufferedReader(new FileReader(proc))) {
            String line;
            while ((line = reader.readLine()) != null) {
                String trimmed = line.trim();
                if (trimmed.isEmpty() || trimmed.startsWith("#")) continue;
                String[] fields = trimmed.split("\\s+");
                if (fields.length < 4) continue;
                seen++;
                if ("1".equals(fields[3])) enabled++;
            }
        } catch (Exception e) {
            return new CgroupResult(false, " не удалось прочитать /proc/cgroups");
        }
        boolean mount = new File("/sys/fs/cgroup").isDirectory();
        boolean ok = seen > 0 && enabled > 0 && mount;
        String detail = " контроллеров включено: " + enabled + "/" + seen +
            (mount ? "; /sys/fs/cgroup доступен" : "; точка монтирования не найдена");
        return new CgroupResult(ok, detail);
    }

    private static String mark(boolean value) {
        return value ? "✓" : "!";
    }

    private static final class CgroupResult {
        final boolean available;
        final String detail;
        CgroupResult(boolean available, String detail) {
            this.available = available;
            this.detail = detail;
        }
    }
}
