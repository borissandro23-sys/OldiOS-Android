package sys.borissandro23.oldios;

import android.app.Activity;
import android.app.ActivityManager;
import android.app.AlertDialog;
import android.content.Intent;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.StatFs;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.RandomAccessFile;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.security.MessageDigest;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

public class MainActivity extends Activity {
    private static final int PICK_MACHO_REQUEST = 6201;
    private static final int PICK_DYLIB_REQUEST = 6202;
    private static final int PICK_IPSW_REQUEST = 6203;
    private static final int EXPORT_HARDLINK_AUDIT_REQUEST = 6204;
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private LinearLayout page;
    private TextView status;
    private ProgressBar progress;
    private EditText deviceField;
    private JSONArray firmwares = new JSONArray();
    private int selectedFirmware = -1;
    private File downloadedIpsw;
    private String screen = "home";
    private int wizardStep = 0;
    private String lastKernelReport = "";
    private String lastReportText = "";
    private Button reportCopyButton;
    private volatile boolean fullDiagnosticsRunning = false;
    private volatile boolean cancelFullDiagnostics = false;
    private volatile String fullDiagnosticReport = "";
    private volatile boolean hfsxExtractionRunning = false;
    private volatile boolean cancelHfsxExtraction = false;
    private volatile String lastHfsxExtractionReport = "";
    private volatile boolean rootFsInspectionRunning = false;
    private volatile String lastRootFsReport = "";
    private LinearLayout rootFsRows;
    private Button rootFsCopyButton;

    private final int BG = 0xFF10141D;
    private final int CARD = 0xFF1C2431;
    private final int WHITE = 0xFFF3F5F8;
    private final int MUTED = 0xFFADB8C7;
    private final int GREEN = 0xFF55C98A;
    private final int AMBER = 0xFFFFC266;
    private final int RED = 0xFFFF7777;

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().setStatusBarColor(BG);
        getWindow().setNavigationBarColor(BG);
        showHome();
        checkForUpdates();
    }

    private int dp(float v) {
        return (int) (v * getResources().getDisplayMetrics().density + 0.5f);
    }

    private TextView text(String value, int size, int color, boolean bold) {
        TextView t = new TextView(this);
        t.setText(value);
        t.setTextSize(size);
        t.setTextColor(color);
        if (bold) t.setTypeface(android.graphics.Typeface.DEFAULT, android.graphics.Typeface.BOLD);
        t.setPadding(0, dp(3), 0, dp(3));
        return t;
    }

    private void addText(LinearLayout parent, String value, int size, int color, boolean bold) {
        parent.addView(text(value, size, color, bold));
    }

    private LinearLayout card(LinearLayout parent) {
        LinearLayout c = new LinearLayout(this);
        c.setOrientation(LinearLayout.VERTICAL);
        c.setPadding(dp(16), dp(14), dp(16), dp(14));
        c.setBackgroundColor(CARD);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.bottomMargin = dp(12);
        parent.addView(c, lp);
        return c;
    }

    private Button button(LinearLayout parent, String label, View.OnClickListener action) {
        Button b = new Button(this);
        b.setText(label);
        b.setAllCaps(false);
        b.setOnClickListener(action);
        parent.addView(b, new LinearLayout.LayoutParams(-1, -2));
        return b;
    }

    private void base(String title, String subtitle) {
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        page.setPadding(dp(20), dp(24), dp(20), dp(24));
        page.setBackgroundColor(BG);
        scroll.addView(page);

        addText(page, title, 27, WHITE, true);
        addText(page, subtitle, 14, MUTED, false);
        Button back = new Button(this);
        back.setText("← Главная");
        back.setAllCaps(false);
        back.setOnClickListener(v -> showHome());
        LinearLayout.LayoutParams bp = new LinearLayout.LayoutParams(-2, -2);
        bp.topMargin = dp(8);
        bp.bottomMargin = dp(12);
        page.addView(back, bp);
        setContentView(scroll);
    }

    private void showHome() {
        showWizardStep(0);
    }

    private void addWizardNavigation(int step) {
        LinearLayout nav = new LinearLayout(this);
        nav.setOrientation(LinearLayout.HORIZONTAL);
        nav.setGravity(Gravity.CENTER_VERTICAL);
        LinearLayout.LayoutParams row = new LinearLayout.LayoutParams(-1, -2);
        row.topMargin = dp(18);
        page.addView(nav, row);

        if (step > 0) {
            Button back = new Button(this);
            back.setText("Назад");
            back.setAllCaps(false);
            back.setOnClickListener(v -> showWizardStep(step - 1));
            nav.addView(back, new LinearLayout.LayoutParams(0, -2, 1));
        } else {
            View spacer = new View(this);
            nav.addView(spacer, new LinearLayout.LayoutParams(0, 1, 1));
        }

        Button next = new Button(this);
        next.setText(step == 3 ? "Завершить" : "Далее  →");
        next.setAllCaps(false);
        next.setOnClickListener(v -> {
            if (step == 3) showHome();
            else showWizardStep(step + 1);
        });
        nav.addView(next, new LinearLayout.LayoutParams(0, -2, 1));
    }

    private void showWizardStep(int step) {
        wizardStep = Math.max(0, Math.min(3, step));
        if (wizardStep == 0) {
            screen = "home";
            base("Welcome to Old iOS Android", "Мастер подготовки iOS 6.1.3 на Android");
            LinearLayout welcome = card(page);
            addText(welcome, "Выбери семейство устройства", 19, WHITE, true);
            addText(welcome, "Сейчас доступна подготовка прошивки iPhone4,1 (iPhone 4S). Поддержка iPad появится позже.", 14, MUTED, false);
            Button iphone = button(welcome, "iPhone · iPhone 4S (iPhone4,1)", v -> {
                deviceField = null;
                showWizardStep(1);
            });
            Button ipad = button(welcome, "iPad · скоро", v -> {
                new AlertDialog.Builder(this).setTitle("Поддержка iPad")
                    .setMessage("Для iPad пока нет проверенного профиля прошивки и ключа расшифровки.")
                    .setPositiveButton("Понятно", null).show();
            });
            ipad.setEnabled(false);
            button(welcome, "Импортировать IPSW с устройства", v -> confirmImportIpsw());
            button(welcome, "Проверить обновление", v -> checkForUpdates());
            status = text("Проверка обновлений доступна вручную.", 13, MUTED, false);
            welcome.addView(status);
            addText(page, "01 / 04", 13, MUTED, true);
        } else if (wizardStep == 1) {
            screen = "wizard_hardware";
            base("Проверка ядра и устройства", "02 / 04 · совместимость Android");
            LinearLayout c = card(page);
            addText(c, "Системная диагностика", 18, WHITE, true);
            addText(c, "Считаем архитектуру ARM, ABI, версию Linux, память, OpenGL ES и свободное место.", 14, MUTED, false);
            status = text("Автоматически проверяю ядро, CPU, Vulkan и RAM…", 13, MUTED, false);
            c.addView(status);
            hardwareStatusRows = new LinearLayout(this);
            hardwareStatusRows.setOrientation(LinearLayout.VERTICAL);
            c.addView(hardwareStatusRows);
            hardwareCopyButton = button(c, "Скопировать отчёт", v -> copyHardwareReport());
            hardwareCopyButton.setEnabled(!lastHardwareReport.isEmpty());
            addWizardNavigation(1);
            runHardwareChecks();
        } else if (wizardStep == 2) {
            screen = "firmware";
            base("Загрузка и подготовка iOS", "03 / 04 · IPSW → RootFS → проверки");
            LinearLayout choose = card(page);
            addText(choose, "Модель устройства", 16, WHITE, true);
            deviceField = new EditText(this);
            deviceField.setSingleLine(true);
            deviceField.setText("iPhone4,1");
            deviceField.setHint("Например, iPhone4,1");
            choose.addView(deviceField);
            button(choose, "Найти iOS 6.1.3", v -> findFirmwares());


            LinearLayout actions = card(page);
            addText(actions, "Подготовка системы", 16, WHITE, true);
            button(actions, "Скачать выбранную IPSW", v -> downloadSelected());
            button(actions, "Импортировать IPSW с устройства", v -> confirmImportIpsw());
            button(actions, "Распаковать IPSW", v -> extractIpsw());
            button(actions, "Проверить DMG внутри IPSW", v -> diagnoseDmgs());
            button(actions, "Разобрать заголовок encrcdsa", v -> inspectEncryptedRootHeader());
            button(actions, "Расшифровать RootFS DMG", v -> decryptRootDmg());
            button(actions, "Запустить полную диагностику", v -> runFullDiagnostics());
            button(actions, "Остановить диагностику", v -> requestStopFullDiagnostics());
            button(actions, "Скопировать полный отчёт", v -> copyFullDiagnosticReport());
            button(actions, "Извлечь HFSX (файлы и папки)", v -> extractHfsxRootDmg());
            button(actions, "Экспортировать dylib в Android/media", v -> exportLibrariesToMedia());
            button(actions, "Извлечь dyld Shared Cache", v -> extractDyldSharedCache());
            button(actions, "Проверить образ напрямую в Shared Cache", v -> inspectSharedCacheBackedImage());
            button(actions, "Остановить извлечение", v -> requestStopHfsxExtraction());
            button(actions, "Скопировать отчёт извлечения", v -> copyHfsxExtractionReport());
            button(actions, "Скопировать полный отчёт HFSX", v -> copyFullHfsxExtractionReport());
            button(actions, "Проверить извлечённый RootFS", v -> runRootFsInspection());
            button(actions, "Проверить и распаковать decmpfs Type 4", v -> runDecmpfsType4Audit());
            button(actions, "Скопировать отчёт decmpfs", v -> copyDecmpfsType4Report());
            rootFsRows = new LinearLayout(this);
            rootFsRows.setOrientation(LinearLayout.VERTICAL);
            actions.addView(rootFsRows);
            rootFsCopyButton = button(actions, "Скопировать отчёт RootFS", v -> copyRootFsReport());
            button(actions, "Экспорт Hardlink Audit", v -> exportHardlinkAudit());
            button(actions, "Скопировать строки Hardlink Audit", v -> copyRelevantHardlinkAudit());
            rootFsCopyButton.setEnabled(!lastRootFsReport.isEmpty());
            progress = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
            progress.setMax(1000);
            actions.addView(progress, new LinearLayout.LayoutParams(-1, dp(8)));
            status = text("Найди IPSW для iPhone4,1. Файл будет сохранён в приватной папке приложения.", 14, MUTED, false);
            actions.addView(status);
            reportCopyButton = button(actions, "Скопировать отчёт", v -> copyCurrentReport());
            reportCopyButton.setEnabled(!lastReportText.isEmpty());
            addText(page, "IPSW распаковывается внутри приложения. Прошивка физического iPhone или iPad не выполняется.", 13, MUTED, false);
            addWizardNavigation(2);
        } else {
            screen = "wizard_launch";
            base("Первый запуск", "04 / 04 · подготовленная среда");
            LinearLayout c = card(page);
            addText(c, "RootFS iOS 6.1.3", 18, WHITE, true);
            addText(c, "После расшифровки и проверок образ будет подготовлен для следующего этапа разработки.", 14, MUTED, false);
            addText(c, "Сейчас приложение умеет расшифровать RootFS, разобрать UDIF/BLKX, проверить заголовок HFSX и прочитать заголовок Catalog B-tree.", 13, MUTED, false);
            LinearLayout note = card(page);
            addText(note, "Состояние запуска", 16, WHITE, true);
            addText(note, "SpringBoard пока не запускается. Для этого ещё нужны чтение файлов каталога, извлечение системных библиотек и совместимая среда выполнения Darwin/UIKit.", 14, AMBER, false);
            button(page, "Открыть iKernel-6", v -> showKernel6());
            addWizardNavigation(3);
        }
    }

    private void showHardware() {
        screen = "hardware";
        base("Проверка устройства", "Этап 1 из 2 · диагностика Android и Linux");
        LinearLayout c = card(page);
        addText(c, "Проверки совместимости", 18, WHITE, true);
        status = text("Собираю данные устройства…", 14, MUTED, false);
        c.addView(status);
        button(page, "Повторить проверку", v -> runHardwareChecks());
        runHardwareChecks();
    }

    private LinearLayout hardwareStatusRows;
    private Button hardwareCopyButton;
    private String lastHardwareReport = "";

    private void runHardwareChecks() {
        if (status != null) status.setText("Проверяю 4 компонента…");
        if (hardwareStatusRows != null) hardwareStatusRows.removeAllViews();
        if (hardwareCopyButton != null) hardwareCopyButton.setEnabled(false);
        worker.execute(() -> {
            String kernelStatus = "!", cpuStatus = "!", vulkanStatus = "!", ramStatus = "!";
            StringBuilder report = new StringBuilder("ДИАГНОСТИКА СОВМЕСТИМОСТИ\\n");
            try {
                android.system.StructUtsname uts = android.system.Os.uname();
                ActivityManager am = (ActivityManager) getSystemService(ACTIVITY_SERVICE);
                ActivityManager.MemoryInfo mem = new ActivityManager.MemoryInfo();
                am.getMemoryInfo(mem);
                String cpu = readSmallFile("/proc/cpuinfo", 12000);
                String features = "";
                for (String line : cpu.split("\\n")) {
                    String lower = line.toLowerCase(java.util.Locale.US);
                    if (lower.startsWith("features") || lower.startsWith("flags")) {
                        features = lower;
                        break;
                    }
                }
                boolean arm64 = false;
                for (String abi : Build.SUPPORTED_ABIS) if ("arm64-v8a".equals(abi)) arm64 = true;
                boolean neon = features.contains(" asimd") || features.contains(" neon") ||
                    features.endsWith("asimd") || features.endsWith("neon");
                String kernel = uts.release == null ? "" : uts.release;
                boolean kernelReadable = !kernel.isEmpty() && uts.machine != null && !uts.machine.isEmpty();
                kernelStatus = kernelReadable ? "!" : "✕";
                cpuStatus = (arm64 && neon) ? "✓" : (arm64 || neon ? "!" : "✕");

                android.content.pm.PackageManager pm = getPackageManager();
                boolean hasVulkan = pm.hasSystemFeature("android.hardware.vulkan.level") ||
                    pm.hasSystemFeature("android.hardware.vulkan.version");
                String vkLevel = "не объявлен";
                String vkVersion = "не объявлена";
                try {
                    android.content.pm.FeatureInfo[] featuresInfo = pm.getSystemAvailableFeatures();
                    for (android.content.pm.FeatureInfo fi : featuresInfo) {
                        if ("android.hardware.vulkan.level".equals(fi.name)) vkLevel = String.valueOf(fi.version);
                        if ("android.hardware.vulkan.version".equals(fi.name))
                            vkVersion = String.format(java.util.Locale.US, "%d.%d",
                                (fi.version >>> 22) & 0x7F, (fi.version >>> 12) & 0x3FF);
                    }
                } catch (Exception ignored) {}
                vulkanStatus = hasVulkan ? "!" : "✕";
                ramStatus = mem.totalMem >= 6L * 1024 * 1024 * 1024 ? "✓" :
                    mem.totalMem >= 4L * 1024 * 1024 * 1024 ? "!" : "✕";

                report.append("Linux Kernel: ").append(kernelStatus).append("\\n")
                    .append("Версия: ").append(kernel).append("\\n")
                    .append("Архитектура: ").append(uts.machine).append("\\n")
                    .append("Минимальная версия ядра для runtime пока не зафиксирована; требуется сверка с выбранной реализацией.\\n\\n")
                    .append(KernelCompatibility.inspect()).append("\n\n")
                    .append("CPU Instructions: ").append(cpuStatus).append("\\n")
                    .append("ABI: ").append(join(Build.SUPPORTED_ABIS)).append("\\n")
                    .append("NEON/ASIMD: ").append(neon ? "доступен" : "не подтверждён").append("\\n")
                    .append("Проверка остальных расширений зависит от /proc/cpuinfo.\\n\\n")
                    .append("Vulkan Driver: ").append(vulkanStatus).append("\\n")
                    .append("Vulkan feature: ").append(hasVulkan ? "объявлен Android" : "не объявлен").append("\\n")
                    .append("API version: ").append(vkVersion).append("; level: ").append(vkLevel).append("\\n")
                    .append("Точный номер драйвера и его расширения требуют нативного Vulkan-запроса.\\n\\n")
                    .append("RAM: ").append(ramStatus).append("\\n")
                    .append("Всего по Android: ").append(formatBytes(mem.totalMem)).append("\\n")
                    .append("Доступно сейчас: ").append(formatBytes(mem.availMem)).append("\\n")
                    .append("Пороги RAM: OK от 6 GiB, WARNING от 4 GiB; это предварительные пороги приложения, не подтверждение совместимости runtime.");
            } catch (Exception e) {
                report.append("Ошибка чтения данных: ").append(e.getMessage());
                kernelStatus = cpuStatus = vulkanStatus = ramStatus = "!";
            }
            String result = report.toString();
            String[] labels = {"Linux Kernel", "CPU Instructions", "Vulkan Driver", "RAM"};
            String[] values = {kernelStatus, cpuStatus, vulkanStatus, ramStatus};
            runOnUiThread(() -> {
                if (hardwareStatusRows != null) {
                    hardwareStatusRows.removeAllViews();
                    for (int i = 0; i < labels.length; i++) {
                        TextView line = text(labels[i] + "     " + values[i], 16, 
                            "✓".equals(values[i]) ? 0xFF35C759 : "✕".equals(values[i]) ? 0xFFFF453A : 0xFFFF9F0A, true);
                        hardwareStatusRows.addView(line);
                        View divider = new View(this);
                        divider.setBackgroundColor(0x33444444);
                        hardwareStatusRows.addView(divider, new LinearLayout.LayoutParams(-1, dp(1)));
                    }
                }
                if (status != null) status.setText("Проверка завершена. Подробности доступны в отчёте.");
                lastHardwareReport = result;
                if (hardwareCopyButton != null) hardwareCopyButton.setEnabled(true);
            });
        });
    }

    private void copyHardwareReport() {
        if (lastHardwareReport.isEmpty()) return;
        android.content.ClipboardManager clipboard =
            (android.content.ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
        clipboard.setPrimaryClip(android.content.ClipData.newPlainText("OldiOS compatibility report", lastHardwareReport));
        android.widget.Toast.makeText(this, "Отчёт совместимости скопирован", android.widget.Toast.LENGTH_SHORT).show();
    }

    private String readSmallFile(String path, int limit) {
        try (InputStream in = new FileInputStream(path)) {
            byte[] b = new byte[limit];
            int n = in.read(b);
            return n > 0 ? new String(b, 0, n, java.nio.charset.StandardCharsets.UTF_8) : "";
        } catch (Exception e) { return ""; }
    }

    private String join(String[] values) {
        StringBuilder b = new StringBuilder();
        for (String s : values) { if (b.length() > 0) b.append(", "); b.append(s); }
        return b.toString();
    }

    private String formatBytes(long bytes) {
        if (bytes < 1024) return bytes + " Б";
        double v = bytes;
        String[] units = {"КБ", "МБ", "ГБ", "ТБ"};
        int i = -1;
        do { v /= 1024.0; i++; } while (v >= 1024 && i < units.length - 1);
        return String.format(java.util.Locale.US, "%.2f %s", v, units[i]);
    }

    private void showKernel6() {
        screen = "kernel";
        base("iKernel-6", "Этап 3 · загрузчик ARM Mach-O");
        LinearLayout c = card(page);
        addText(c, "Проверка исполняемого файла", 17, WHITE, true);
        addText(c, "Выбери бинарный файл из папки .app. Загрузчик проверит архитектуру, сегменты, права памяти и начальные ARM-регистры.", 14, MUTED, false);
        button(c, "Выбрать Mach-O файл", v -> chooseMachO());
        kernelCopyButton = button(c, "Скопировать отчёт", v -> copyKernelReport());
        kernelCopyButton.setEnabled(!lastKernelReport.isEmpty());
        button(c, "Проверить dylib зависимости", v -> chooseDylibs());        status = text(lastKernelReport.isEmpty()
            ? "Код приложения iOS на этом этапе не запускается."
            : lastKernelReport, 14, MUTED, false);
        c.addView(status);

        LinearLayout note = card(page);
        addText(note, "Текущий этап", 16, WHITE, true);
        addText(note, "Начальная проверка выбранных dylib: архитектура и тип MH_DYLIB. Полный поиск зависимостей, relocation, binding и запуск ARM-кода ещё разрабатываются.", 13, MUTED, false);
    }

    private Button kernelCopyButton;

    private void copyKernelReport() {
        if (lastKernelReport.isEmpty()) return;
        android.content.ClipboardManager clipboard =
            (android.content.ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
        clipboard.setPrimaryClip(android.content.ClipData.newPlainText("iKernel-6", lastKernelReport));
        setKernelStatus("Отчёт скопирован в буфер обмена.");
    }

    private void confirmImportIpsw() {
        new AlertDialog.Builder(this)
            .setTitle("Предупреждение о совместимости")
            .setMessage("Другие сборки iOS могут работать нестабильно или вообще не запускаться. Сейчас проверенный сценарий подготовки рассчитан на iPhone4,1 · iOS 6.1.3 · build 10B329. Для другой модели или версии могут отсутствовать ключи, поддержка формата и нужные компоненты. Импорт IPSW не означает, что прошивка сможет запуститься.")
            .setPositiveButton("Продолжить", (dialog, which) -> chooseIpswFile())
            .setNegativeButton("Отмена", null)
            .show();
    }

    private void chooseIpswFile() {
        Intent picker = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        picker.addCategory(Intent.CATEGORY_OPENABLE);
        picker.setType("*/*");
        picker.putExtra(Intent.EXTRA_TITLE, "Выбрать файл IPSW");
        startActivityForResult(picker, PICK_IPSW_REQUEST);
    }

    private void importIpsw(Uri uri) {
        setStatus("Импортирую IPSW во внутреннее хранилище приложения…");
        worker.execute(() -> {
            File dir = new File(getFilesDir(), "firmware");
            File target = new File(dir, "imported-firmware.ipsw");
            File temp = new File(dir, "imported-firmware.ipsw.part");
            try {
                if (!dir.exists() && !dir.mkdirs()) throw new Exception("Не удалось создать каталог firmware.");
                long total = 0;
                byte[] buffer = new byte[256 * 1024];
                try (InputStream in = getContentResolver().openInputStream(uri);
                     FileOutputStream out = new FileOutputStream(temp)) {
                    if (in == null) throw new Exception("Не удалось открыть выбранный файл.");
                    int n;
                    while ((n = in.read(buffer)) != -1) {
                        total += n;
                        if (total > 20L * 1024 * 1024 * 1024) throw new Exception("Файл превышает лимит импорта 20 ГБ.");
                        out.write(buffer, 0, n);
                    }
                    out.flush();
                }
                if (total < 4) throw new Exception("Файл слишком маленький для IPSW.");
                byte[] signature = new byte[4];
                try (InputStream in = new FileInputStream(temp)) {
                    if (in.read(signature) != 4) throw new Exception("Не удалось прочитать заголовок файла.");
                }
                if (signature[0] != 'P' || signature[1] != 'K') throw new Exception("Файл не похож на IPSW: ZIP-сигнатура PK не найдена.");
                if (target.exists() && !target.delete()) throw new Exception("Не удалось заменить предыдущий импорт.");
                if (!temp.renameTo(target)) throw new Exception("Не удалось сохранить импортированный IPSW.");
                downloadedIpsw = target;
                setStatus("✓ IPSW импортирована.\\nРазмер: " + formatBytes(total) +
                    "\\nФайл: " + target.getAbsolutePath() +
                    "\\nАрхив проверен по ZIP-сигнатуре. Модель и совместимость прошивки ещё нужно проверить.\\nТеперь можно нажать «Распаковать IPSW».");
            } catch (Exception e) {
                temp.delete();
                setStatus("Ошибка импорта IPSW: " + e.getMessage());
            }
        });
    }
    private void chooseDylibs() {
        Intent picker = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        picker.addCategory(Intent.CATEGORY_OPENABLE);
        picker.setType("*/*");
        picker.putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true);
        startActivityForResult(picker, PICK_DYLIB_REQUEST);
    }

    private void chooseMachO() {
        Intent picker = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        picker.addCategory(Intent.CATEGORY_OPENABLE);
        picker.setType("*/*");
        startActivityForResult(picker, PICK_MACHO_REQUEST);
    }

    private void setKernelStatus(String value) {
        runOnUiThread(() -> {
            if ("kernel".equals(screen) && status != null) status.setText(value);
        });
    }

    private void showFirmware() {
        screen = "firmware";
        base("Подготовка IPSW", "Этап 2 из 2 · загрузка и распаковка iOS 6.1.3");
        LinearLayout choose = card(page);
        addText(choose, "Модель устройства", 16, WHITE, true);
        deviceField = new EditText(this);
        deviceField.setSingleLine(true);
        deviceField.setText("iPhone4,1");
        deviceField.setHint("Например, iPhone4,1");
        choose.addView(deviceField);
        button(choose, "Найти iOS 6.1.3", v -> findFirmwares());

        LinearLayout actions = card(page);
        addText(actions, "Загрузка и распаковка", 16, WHITE, true);
        button(actions, "Скачать выбранную IPSW", v -> downloadSelected());
        button(actions, "Распаковать IPSW", v -> extractIpsw());
        button(actions, "Проверить DMG внутри IPSW", v -> diagnoseDmgs());
        button(actions, "Разобрать заголовок encrcdsa", v -> inspectEncryptedRootHeader());
        button(actions, "Расшифровать rootfs DMG", v -> decryptRootDmg());
        button(actions, "Проверить UDIF / BLKX", v -> inspectDecryptedRootDmg());
        button(actions, "Проверить HFSX", v -> inspectHfsxRootDmg());
        button(actions, "Проверить Catalog B-tree", v -> inspectCatalogBtree());
        progress = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        progress.setMax(1000);
        actions.addView(progress, new LinearLayout.LayoutParams(-1, dp(8)));
        status = text("Укажи идентификатор устройства и найди прошивку.", 14, MUTED, false);
        actions.addView(status);
        reportCopyButton = button(actions, "Скопировать отчёт", v -> copyCurrentReport());
        reportCopyButton.setEnabled(!lastReportText.isEmpty());
        addText(page, "Файл сохраняется в приватное хранилище приложения. Прошивка физического телефона не выполняется.", 13, MUTED, false);
    }

    private void setStatus(String value) {
        lastReportText = value == null ? "" : value;
        runOnUiThread(() -> {
            if (status != null) status.setText(value);
            if (reportCopyButton != null) reportCopyButton.setEnabled(!lastReportText.isEmpty());
        });
    }

    private void copyCurrentReport() {
        if (lastReportText.isEmpty()) return;
        android.content.ClipboardManager clipboard =
            (android.content.ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
        clipboard.setPrimaryClip(android.content.ClipData.newPlainText("OldiOS-Android report", lastReportText));
        android.widget.Toast.makeText(this, "Отчёт скопирован", android.widget.Toast.LENGTH_SHORT).show();
    }

    private void findFirmwares() {
        String device = deviceField.getText().toString().trim();
        if (!device.matches("[A-Za-z0-9,]+")) { setStatus("Некорректный идентификатор устройства."); return; }
        setStatus("Проверяю каталог прошивок…");
        worker.execute(() -> {
            try {
                HttpURLConnection c = (HttpURLConnection) new URL("https://api.ipsw.me/v4/device/" + device + "?type=ipsw").openConnection();
                c.setConnectTimeout(15000); c.setReadTimeout(20000);
                try (InputStream in = c.getInputStream()) {
                    JSONObject response = new JSONObject(new String(readFully(in), java.nio.charset.StandardCharsets.UTF_8));
                    JSONArray all = response.optJSONArray("firmwares");
                    JSONArray matches = new JSONArray();
                    if (all != null) for (int i = 0; i < all.length(); i++) {
                        JSONObject fw = all.getJSONObject(i);
                        if ("6.1.3".equals(fw.optString("version"))) matches.put(fw);
                    }
                    if (matches.length() == 0) throw new Exception("Для " + device + " iOS 6.1.3 в каталоге не найдена.");
                    firmwares = matches;
                    selectedFirmware = -1;
                    String[] labels = new String[matches.length()];
                    for (int i = 0; i < matches.length(); i++) {
                        JSONObject fw = matches.getJSONObject(i);
                        labels[i] = "iOS 6.1.3 · " + fw.optString("buildid") + " · " +
                            (fw.optBoolean("signed") ? "подписана" : "не подписана");
                    }
                    runOnUiThread(() -> new AlertDialog.Builder(this).setTitle("Выбрать прошивку")
                        .setItems(labels, (dialog, which) -> {
                            selectedFirmware = which;
                            try {
                                JSONObject fw = firmwares.getJSONObject(which);
                                setStatus("Выбрана iOS 6.1.3 (" + fw.optString("buildid") + ")\nРазмер: " +
                                    formatBytes(fw.optLong("filesize")) + "\nSHA-1: " + fw.optString("sha1sum"));
                            } catch (Exception e) { setStatus(e.getMessage()); }
                        }).setNegativeButton("Отмена", null).show());
                } finally { c.disconnect(); }
            } catch (Exception e) { setStatus("Ошибка поиска: " + e.getMessage()); }
        });
    }

    private void downloadSelected() {
        if (selectedFirmware < 0) { setStatus("Сначала найди и выбери прошивку."); return; }
        worker.execute(() -> {
            File target = null;
            try {
                JSONObject fw = firmwares.getJSONObject(selectedFirmware);
                if (!"6.1.3".equals(fw.optString("version"))) throw new Exception("Разрешена только iOS 6.1.3.");
                URL url = new URL(fw.getString("url"));
                requireAppleHost(url.getHost());
                File dir = new File(getFilesDir(), "firmware");
                if (!dir.exists() && !dir.mkdirs()) throw new Exception("Не удалось создать каталог firmware.");
                target = new File(dir, "iOS-6.1.3-" + fw.optString("buildid", "unknown") + ".ipsw");
                long expected = fw.optLong("filesize", -1);
                setStatus("Подключаюсь к серверу Apple…");
                HttpURLConnection c = (HttpURLConnection) url.openConnection();
                c.setConnectTimeout(20000); c.setReadTimeout(60000); c.setInstanceFollowRedirects(true);
                try (InputStream in = new BufferedInputStream(c.getInputStream());
                     FileOutputStream out = new FileOutputStream(target)) {
                    requireAppleHost(c.getURL().getHost());
                    byte[] buffer = new byte[1024 * 1024];
                    long total = 0; int n;
                    while ((n = in.read(buffer)) != -1) {
                        out.write(buffer, 0, n); total += n;
                        if (expected > 0) {
                            int pct = (int) Math.min(1000, total * 1000 / expected);
                            runOnUiThread(() -> { if (progress != null) progress.setProgress(pct); });
                            setStatus("Загрузка iOS 6.1.3: " + (pct / 10) + "% · " + formatBytes(total));
                        }
                    }
                } finally { c.disconnect(); }
                if (expected > 0 && target.length() != expected) throw new Exception("Размер файла не совпал с каталогом.");
                String sha = fw.optString("sha1sum", "");
                if (!sha.isEmpty() && !sha1(target).equalsIgnoreCase(sha)) throw new Exception("SHA-1 не совпал.");
                downloadedIpsw = target;
                setStatus("✓ IPSW скачана и проверена.\n" + target.getAbsolutePath() + "\nМожно распаковать архив.");
            } catch (Exception e) {
                if (target != null && target.exists()) target.delete();
                setStatus("Ошибка загрузки: " + e.getMessage());
            }
        });
    }

    private void requireAppleHost(String value) throws Exception {
        String host = value.toLowerCase(java.util.Locale.US);
        if (!host.equals("apple.com") && !host.endsWith(".apple.com"))
            throw new Exception("Скачивание разрешено только с доменов Apple: " + host);
    }

    private String sha1(File file) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-1");
        try (InputStream in = new BufferedInputStream(new FileInputStream(file))) {
            byte[] b = new byte[1024 * 1024]; int n;
            while ((n = in.read(b)) != -1) digest.update(b, 0, n);
        }
        StringBuilder out = new StringBuilder();
        for (byte b : digest.digest()) out.append(String.format("%02x", b & 255));
        return out.toString();
    }

    private void extractIpsw() {
        if (downloadedIpsw == null || !downloadedIpsw.isFile()) {
            File dir = new File(getFilesDir(), "firmware");
            File[] files = dir.listFiles((d, name) -> name.endsWith(".ipsw"));
            if (files != null && files.length > 0) downloadedIpsw = files[0];
        }
        if (downloadedIpsw == null || !downloadedIpsw.isFile()) { setStatus("Сначала скачай IPSW."); return; }
        worker.execute(() -> {
            File destination = new File(getFilesDir(), "firmware/extracted");
            if (!destination.exists() && !destination.mkdirs()) { setStatus("Не удалось создать папку распаковки."); return; }
            setStatus("Распаковка ZIP-содержимого IPSW…");
            try (ZipInputStream zip = new ZipInputStream(new BufferedInputStream(new FileInputStream(downloadedIpsw)))) {
                byte[] buffer = new byte[256 * 1024]; long total = 0; int entries = 0; ZipEntry entry;
                while ((entry = zip.getNextEntry()) != null) {
                    if (++entries > 200000) throw new Exception("Слишком много элементов в архиве.");
                    File output = new File(destination, entry.getName());
                    String root = destination.getCanonicalPath() + File.separator;
                    if (!output.getCanonicalPath().startsWith(root)) throw new Exception("Небезопасный путь в архиве.");
                    if (entry.isDirectory()) {
                        if (!output.exists() && !output.mkdirs()) throw new Exception("Не удалось создать каталог.");
                    } else {
                        File parent = output.getParentFile();
                        if (parent != null && !parent.exists() && !parent.mkdirs()) throw new Exception("Не удалось создать каталог.");
                        try (BufferedOutputStream out = new BufferedOutputStream(new FileOutputStream(output))) {
                            int n;
                            while ((n = zip.read(buffer)) != -1) {
                                total += n;
                                if (total > 50L * 1024 * 1024 * 1024) throw new Exception("Превышен лимит распаковки 50 ГБ.");
                                out.write(buffer, 0, n);
                            }
                        }
                    }
                    zip.closeEntry();
                    if (entries % 100 == 0) setStatus("Распаковка: " + entries + " элементов · " + formatBytes(total));
                }
                setStatus("✓ ZIP-часть IPSW распакована.\nЭлементов: " + entries + "\nРазмер: " + formatBytes(total) +
                    "\nПапка: " + destination.getAbsolutePath() +
                    "\nВнутренние DMG/AEA/APFS и подготовка системного rootfs пока не реализованы.");
            } catch (Exception e) { setStatus("Ошибка распаковки: " + e.getMessage()); }
        });
    }


    private void diagnoseDmgs() {
        File root = new File(getFilesDir(), "firmware/extracted");
        if (!root.isDirectory()) {
            setStatus("Сначала распакуй IPSW.");
            return;
        }
        worker.execute(() -> {
            StringBuilder report = new StringBuilder("ДИАГНОСТИКА DMG\\n");
            java.util.ArrayDeque<File> pending = new java.util.ArrayDeque<>();
            pending.add(root);
            int found = 0;
            try {
                while (!pending.isEmpty()) {
                    File dir = pending.removeFirst();
                    File[] children = dir.listFiles();
                    if (children == null) continue;
                    for (File file : children) {
                        if (file.isDirectory()) {
                            pending.addLast(file);
                        } else if (file.getName().toLowerCase(java.util.Locale.US).endsWith(".dmg")) {
                            if (++found > 40) throw new Exception("Найдено слишком много DMG; остановка после 40 файлов.");
                            report.append(inspectDmgHeader(file)).append("\\n");
                        }
                    }
                }
                if (found == 0) report.append("DMG-файлы не найдены. Проверь, что IPSW распакована полностью.");
                report.append("\\nВсего DMG: ").append(found);
                setStatus(report.toString());
            } catch (Exception e) {
                setStatus("Ошибка диагностики DMG: " + e.getMessage() + "\\n" + report);
            }
        });
    }

    private void inspectEncryptedRootHeader() {
        File root = new File(getFilesDir(), "firmware/extracted/048-2613-005.dmg");
        if (!root.isFile()) {            setStatus("Сначала распакуй IPSW. Нужен файл 048-2613-005.dmg.");
            return;
        }
        worker.execute(() -> {
            try {
                setStatus(EncryptedDmgHeader.inspect(root));
            } catch (Exception e) {
                setStatus("Ошибка анализа encrcdsa: " + e.getMessage());
            }
        });
    }

    private String inspectDmgHeader(File file) throws Exception {
        try (RandomAccessFile in = new RandomAccessFile(file, "r")) {
            long length = in.length();
            byte[] head = new byte[(int)Math.min(8, length)];
            in.seek(0);
            in.readFully(head);
            int tailLength = (int)Math.min(4096, length);
            byte[] tail = new byte[tailLength];
            in.seek(length - tailLength);
            in.readFully(tail);
            String first = hexBytes(head);
            String last = hexBytes(java.util.Arrays.copyOfRange(tail, Math.max(0, tail.length - 8), tail.length));
            boolean footer = containsAscii(tail, "cdsaencr");
            boolean encryptedV2 = head.length == 8 &&
                new String(head, java.nio.charset.StandardCharsets.US_ASCII).equals("encrcdsa");
            boolean udif = tail.length >= 512 &&
                tail[tail.length - 512] == 'k' && tail[tail.length - 511] == 'o' &&
                tail[tail.length - 510] == 'l' && tail[tail.length - 509] == 'y';
            boolean hfs = false;
            if (length >= 1026) {
                in.seek(1024);
                int a = in.read(), b = in.read();
                hfs = a == 'H' && (b == '+' || b == 'X');
            }
            return file.getName() + " | " + formatBytes(length) +
                " | head=" + first + " | tail=" + last +
                " | encrcdsa-v2=" + (encryptedV2 ? "есть (заголовок в начале)" : "нет") +
                " | cdsaencr-v1-footer=" + (footer ? "есть" : "нет") +
                " | koly=" + (udif ? "есть" : "нет") +
                " | HFS-заголовок=" + (hfs ? "есть" : "нет");
        }
    }

    private boolean containsAscii(byte[] data, String value) {
        byte[] needle = value.getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        outer: for (int i = 0; i <= data.length - needle.length; i++) {
            for (int j = 0; j < needle.length; j++)
                if (data[i + j] != needle[j]) continue outer;
            return true;
        }
        return false;
    }

    private String hexBytes(byte[] data) {
        StringBuilder out = new StringBuilder();
        for (byte b : data) out.append(String.format(java.util.Locale.US, "%02x", b & 255));
        return out.toString();
    }

    private void runFullDiagnostics() {
        if (fullDiagnosticsRunning) {
            setStatus("Полная диагностика уже выполняется.");
            return;
        }
        File image = new File(getFilesDir(), "firmware/extracted/048-2613-005.decrypted.dmg");
        if (!image.isFile()) {
            setStatus("Сначала расшифруй 048-2613-005.dmg.");
            return;
        }
        fullDiagnosticsRunning = true;
        cancelFullDiagnostics = false;
        fullDiagnosticReport = "ПОЛНАЯ ДИАГНОСТИКА iOS 6.1.3\\nФайл: " + image.getName() +
            "\\nРазмер: " + formatBytes(image.length()) + "\\n\\n";
        setStatus(fullDiagnosticReport + "Подготовка проверок…");
        worker.execute(() -> {
            String[][] checks = {
                {"1–2/6 · UDIF / RootFS + BLKX", "UDIF / RootFS + BLKX"},
                {"3/6 · HFSX", "HFSX"},
                {"4/6 · Catalog B-tree", "Catalog B-tree"},
                {"5/6 · Leaf-цепочка Catalog", "Leaf-цепочка Catalog"},
                {"6/6 · Разбор записей Catalog", "Catalog records"}
            };
            String[] results = new String[checks.length];
            boolean failed = false;
            boolean stopped = false;
            try {
                for (int i = 0; i < checks.length; i++) {
                    if (cancelFullDiagnostics) {
                        stopped = true;
                        break;
                    }
                    final int step = i;
                    updateFullDiagnosticStatus(checks[i][0] + " — выполняется…");
                    String report;
                    try {
                        switch (i) {
                            case 0: report = UdifInspector.inspect(image); break;
                            case 1: report = UdifInspector.inspectHfsx(image); break;
                            case 2: report = UdifInspector.inspectCatalogBtree(image); break;
                            case 3: report = UdifInspector.inspectCatalogLeaves(image); break;
                            case 4: report = UdifInspector.inspectCatalogRecords(image); break;
                            default: throw new IllegalStateException("Неизвестная проверка");
                        }
                    } catch (Exception e) {
                        report = "ОШИБКА: " + e.getClass().getSimpleName() + ": " + e.getMessage();
                    }
                    boolean ok = isFullDiagnosticCheckSuccessful(i, report);
                    results[i] = "===== " + checks[i][1] + " =====\\n" + report +
                        "\\nРезультат этапа: " + (ok ? "OK" : "ОШИБКА") + "\\n";
                    appendFullDiagnostic(results[i]);
                    if (!ok) {
                        failed = true;
                        appendFullDiagnostic("Диагностика остановлена: предыдущая проверка не пройдена.\\n");
                        break;
                    }
                }
                if (cancelFullDiagnostics && !failed) stopped = true;
                String ending = stopped ? "ДИАГНОСТИКА ОСТАНОВЛЕНА ПОЛЬЗОВАТЕЛЕМ." :
                    failed ? "ДИАГНОСТИКА ЗАВЕРШЕНА С ОШИБКОЙ." :
                    "ВСЕ ПРОВЕРКИ УСПЕШНО ЗАВЕРШЕНЫ.";
                appendFullDiagnostic("\\n" + ending);
                setStatus(fullDiagnosticReport);
            } catch (Exception e) {
                appendFullDiagnostic("\\nКРИТИЧЕСКАЯ ОШИБКА: " + e.getMessage());
                setStatus(fullDiagnosticReport);
            } finally {
                fullDiagnosticsRunning = false;
                cancelFullDiagnostics = false;
            }
        });
    }

    private boolean isFullDiagnosticCheckSuccessful(int index, String report) {
        if (report == null || report.startsWith("ОШИБКА") ||
            report.contains("НЕ ПОЛНОСТЬЮ ПРОЙДЕНА") || report.contains("Проверка BLKX: ОШИБКА"))
            return false;
        switch (index) {
            case 0:
                return report.contains("Koly trailer: OK") &&
                    report.contains("Проверка BLKX: OK");
            case 1: return report.contains("Проверка заголовка: OK");
            case 2: return report.contains("Проверка Catalog B-tree: OK");
            case 3: return report.contains("Проверка leaf-цепочки: OK");
            case 4: return report.contains("Проверка Catalog records: OK");
            default: return false;
        }
    }

    private void updateFullDiagnosticStatus(String message) {
        String snapshot = fullDiagnosticReport + "\\n" + message;
        runOnUiThread(() -> {
            if (status != null) status.setText(snapshot);
        });
    }

    private void appendFullDiagnostic(String text) {
        fullDiagnosticReport = fullDiagnosticReport + text + "\\n";
        String snapshot = fullDiagnosticReport;
        runOnUiThread(() -> {
            if (status != null) status.setText(snapshot);
        });
    }

    private void requestStopFullDiagnostics() {
        if (!fullDiagnosticsRunning) {
            setStatus("Полная диагностика сейчас не выполняется.");
            return;
        }
        cancelFullDiagnostics = true;
        setStatus(fullDiagnosticReport +
            "\\nОстановка запрошена. Текущая проверка завершится, затем выполнение остановится.");
    }

    private void copyFullDiagnosticReport() {
        String report = fullDiagnosticReport;
        if (report == null || report.isEmpty()) {
            android.widget.Toast.makeText(this, "Полный отчёт пока пуст", android.widget.Toast.LENGTH_SHORT).show();
            return;
        }
        android.content.ClipboardManager clipboard =
            (android.content.ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
        clipboard.setPrimaryClip(android.content.ClipData.newPlainText("OldiOS-Android full diagnostic", report));
        android.widget.Toast.makeText(this, "Полный отчёт скопирован", android.widget.Toast.LENGTH_SHORT).show();
    }

    private File getResourceForkOutputDirectory() {
        File[] mediaDirs = getExternalMediaDirs();
        if (mediaDirs != null) {
            for (File mediaDir : mediaDirs) {
                if (mediaDir == null) continue;
                File output = new File(mediaDir, "ResourceForks");
                if ((!output.exists() && output.mkdirs()) ||
                    (output.isDirectory() && output.canWrite())) return output;
            }
        }
        return new File(getFilesDir(), "ResourceForks");
    }


    private void inspectSharedCacheBackedImage() {
        File root = new File(getFilesDir(), "firmware/rootfs-extracted");
        File cache = new File(root,
            "System/Library/Caches/com.apple.dyld/dyld_shared_cache_armv7");
        if (!cache.isFile()) {
            setStatus("Shared Cache не найден. Сначала расшифруй DMG и извлеки HFSX RootFS.");
            return;
        }
        setStatus("Читаю Mach-O напрямую из Shared Cache…");
        worker.execute(() -> {
            try (DyldSharedCacheBackedReader reader =
                     new DyldSharedCacheBackedReader(cache)) {
                String report = reader.inspectImage("/usr/lib/libSystem.B.dylib");
                setStatus(report);
            } catch (Exception e) {
                setStatus("Ошибка прямого чтения Shared Cache: " + e.getMessage());
            }
        });
    }

    private void extractDyldSharedCache() {
        File root = new File(getFilesDir(), "firmware/rootfs-extracted");
        File cache = new File(root,
            "System/Library/Caches/com.apple.dyld/dyld_shared_cache_armv7");
        if (!cache.isFile()) {
            setStatus("Shared Cache не найден. Сначала расшифруй DMG и извлеки HFSX RootFS.");
            return;
        }
        File base = null;
        File[] mediaDirs = getExternalMediaDirs();
        if (mediaDirs != null) {
            for (File mediaDir : mediaDirs) {
                if (mediaDir == null) continue;
                File candidate = new File(mediaDir, "SharedCache");
                if ((!candidate.exists() && candidate.mkdirs()) ||
                    (candidate.isDirectory() && candidate.canWrite())) {
                    base = candidate;
                    break;
                }
            }
        }
        if (base == null) {
            setStatus("Android/media недоступен. Shared Cache не извлечён.");
            return;
        }
        final File destination = new File(base, "Extracted");
        final File manifest = new File(base, "manifest.json");
        final File errors = new File(base, "errors.log");
        setStatus("Извлекаю образы из dyld_shared_cache_armv7…");
        worker.execute(() -> {
            try {
                DyldSharedCacheExtractor.Result result =
                    DyldSharedCacheExtractor.extract(cache, destination, manifest, errors);
                setStatus("ИЗВЛЕЧЕНИЕ SHARED CACHE ЗАВЕРШЕНО\n" +
                    "Извлечено: " + result.extracted + "\n" +
                    "Ошибок: " + result.errors + "\n" +
                    "Каталог: " + destination.getAbsolutePath() + "\n" +
                    "Manifest: " + manifest.getAbsolutePath() + "\n" +
                    "Ошибки: " + errors.getAbsolutePath() + "\n" +
                    "Mach-O только извлечены и проверены по структуре; код не запускался.");
            } catch (Exception e) {
                setStatus("Ошибка Shared Cache: " + e.getMessage());
            }
        });
    }

    private void exportLibrariesToMedia() {
        File root = new File(getFilesDir(), "firmware/rootfs-extracted");
        if (!root.isDirectory()) {
            setStatus("Сначала извлеки HFSX RootFS.");
            return;
        }
        File output = null;
        File[] mediaDirs = getExternalMediaDirs();
        if (mediaDirs != null) {
            for (File mediaDir : mediaDirs) {
                if (mediaDir == null) continue;
                File candidate = new File(mediaDir, "Libraries");
                if ((!candidate.exists() && candidate.mkdirs()) ||
                    (candidate.isDirectory() && candidate.canWrite())) {
                    output = candidate;
                    break;
                }
            }
        }
        if (output == null) {
            setStatus("Android/media недоступен. Проверь свободное место и разрешения приложения.");
            return;
        }
        final File destination = output;
        setStatus("Ищу динамические библиотеки в RootFS…");
        worker.execute(() -> {
            int copied = 0;
            int skipped = 0;
            long bytes = 0;
            java.util.ArrayDeque<File> pending = new java.util.ArrayDeque<>();
            java.util.HashSet<String> visitedDirectories = new java.util.HashSet<>();
            pending.push(root);
            String rootPath;
            try {
                rootPath = root.getCanonicalPath() + File.separator;
                while (!pending.isEmpty()) {
                    File directory = pending.pop();
                    String directoryPath = directory.getCanonicalPath();
                    if (!directoryPath.startsWith(rootPath) || !visitedDirectories.add(directoryPath)) {
                        skipped++;
                        continue;
                    }
                    File[] entries = directory.listFiles();
                    if (entries == null) { skipped++; continue; }
                    for (File entry : entries) {
                        if (entry.isDirectory()) {
                            String childPath = entry.getCanonicalPath();
                            if (childPath.startsWith(rootPath)) pending.push(entry);
                            else skipped++;
                            continue;
                        }
                        if (!entry.isFile() || !entry.getName().toLowerCase(java.util.Locale.US).endsWith(".dylib")) {
                            continue;
                        }
                        String canonical = entry.getCanonicalPath();
                        if (!canonical.startsWith(rootPath)) { skipped++; continue; }
                        String relative = canonical.substring(rootPath.length());
                        File target = new File(destination, relative);
                        File parent = target.getParentFile();
                        if (parent != null && !parent.isDirectory() && !parent.mkdirs()) {
                            skipped++;
                            continue;
                        }
                        File temp = new File(target.getParentFile(), target.getName() + ".part");
                        try (java.io.InputStream in = new java.io.BufferedInputStream(new FileInputStream(entry));
                             java.io.OutputStream out = new java.io.BufferedOutputStream(new FileOutputStream(temp))) {
                            byte[] buffer = new byte[128 * 1024];
                            int n;
                            while ((n = in.read(buffer)) != -1) {
                                out.write(buffer, 0, n);
                                bytes += n;
                            }
                        } catch (Exception copyError) {
                            temp.delete();
                            skipped++;
                            continue;
                        }
                        if (target.exists() && !target.delete()) {
                            temp.delete();
                            skipped++;
                            continue;
                        }
                        if (!temp.renameTo(target)) {
                            temp.delete();
                            skipped++;
                            continue;
                        }
                        copied++;
                    }
                }
                final int copiedCount = copied;
                final int skippedCount = skipped;
                final long copiedBytes = bytes;
                setStatus("ЭКСПОРТ БИБЛИОТЕК ЗАВЕРШЁН\\n" +
                    "Каталог: " + destination.getAbsolutePath() + "\\n" +
                    "Скопировано .dylib: " + copiedCount + "\\n" +
                    "Пропущено: " + skippedCount + "\\n" +
                    "Размер: " + formatBytes(copiedBytes) + "\\n" +
                    "Экспортируются только файлы .dylib; Mach-O не запускаются.");
            } catch (Exception e) {
                setStatus("Ошибка экспорта библиотек: " + e.getMessage());
            }
        });
    }

    private void extractHfsxRootDmg() {
        if (hfsxExtractionRunning) {
            setStatus("Извлечение HFSX уже выполняется.");
            return;
        }
        File image = new File(getFilesDir(), "firmware/extracted/048-2613-005.decrypted.dmg");
        if (!image.isFile()) {
            setStatus("Сначала расшифруй 048-2613-005.dmg и запусти полную диагностику.");
            return;
        }
        File destination = new File(getFilesDir(), "firmware/rootfs-extracted");
        hfsxExtractionRunning = true;
        cancelHfsxExtraction = false;
        lastHfsxExtractionReport = "";
        if (progress != null) progress.setProgress(0);
        setStatus("Проверяю Catalog, extents и свободное место перед извлечением…");
        worker.execute(() -> {
            final long[] lastUiBytes = {0};
            try {
                File resourceForkDirectory = getResourceForkOutputDirectory();
                String report = HfsxExtractor.extract(image, destination, resourceForkDirectory,
                    (completed, total, written, totalBytes, currentPath) -> {
                        if (cancelHfsxExtraction) return false;
                        boolean update = completed == 0 || completed >= total ||
                            written >= totalBytes || written - lastUiBytes[0] >= 4L * 1024 * 1024;
                        if (update) {
                            lastUiBytes[0] = written;
                            final String message = "Извлечение HFSX: " + completed + " / " + total +
                                " файлов\n" + formatBytes(written) + " / " + formatBytes(totalBytes) +
                                "\n" + currentPath;
                            final int pct = totalBytes <= 0 ? (completed >= total ? 1000 : 0) :
                                (int) Math.min(1000.0, written * 1000.0 / totalBytes);
                            runOnUiThread(() -> {
                                if (progress != null) progress.setProgress(pct);
                                if (status != null) status.setText(message);
                            });
                        }
                        return !cancelHfsxExtraction;
                    });
                lastHfsxExtractionReport = report;
                setStatus(report);
            } catch (Exception e) {
                String prefix = cancelHfsxExtraction ? "ИЗВЛЕЧЕНИЕ ОСТАНОВЛЕНО" :
                    "ОШИБКА ИЗВЛЕЧЕНИЯ HFSX";
                lastHfsxExtractionReport = prefix + "\n" + e.getMessage() +
                    "\nВременный каталог удалён; предыдущий готовый результат сохранён.";
                setStatus(lastHfsxExtractionReport);
            } finally {
                hfsxExtractionRunning = false;
                cancelHfsxExtraction = false;
            }
        });
    }

    private void requestStopHfsxExtraction() {
        if (!hfsxExtractionRunning) {
            setStatus("Извлечение HFSX сейчас не выполняется.");
            return;
        }
        cancelHfsxExtraction = true;
        setStatus("Запрошена остановка. Текущий блок записи завершится, затем временный каталог будет удалён.");
    }

    private void copyHfsxExtractionReport() {
        if (lastHfsxExtractionReport == null || lastHfsxExtractionReport.isEmpty()) {
            android.widget.Toast.makeText(this, "Отчёт извлечения пока пуст", android.widget.Toast.LENGTH_SHORT).show();
            return;
        }
        android.content.ClipboardManager clipboard =
            (android.content.ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
        clipboard.setPrimaryClip(android.content.ClipData.newPlainText(
            "OldiOS-Android HFSX extraction", lastHfsxExtractionReport));
        android.widget.Toast.makeText(this, "Отчёт извлечения скопирован", android.widget.Toast.LENGTH_SHORT).show();
    }

    private void copyFullHfsxExtractionReport() {
        File reportFile = new File(getFilesDir(),
            "firmware/rootfs-extracted/.oldios-full-extraction-report.txt");
        if (!reportFile.isFile()) {
            android.widget.Toast.makeText(this, "Полный отчёт HFSX не найден", android.widget.Toast.LENGTH_SHORT).show();
            return;
        }
        try (FileInputStream input = new FileInputStream(reportFile)) {
            byte[] data = new byte[(int) Math.min(reportFile.length(), 8L * 1024 * 1024)];
            int offset = 0;
            while (offset < data.length) {
                int count = input.read(data, offset, data.length - offset);
                if (count < 0) break;
                offset += count;
            }
            String fullReport = new String(data, 0, offset, java.nio.charset.StandardCharsets.UTF_8);
            android.content.ClipboardManager clipboard =
                (android.content.ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
            clipboard.setPrimaryClip(android.content.ClipData.newPlainText(
                "OldiOS-Android full HFSX report", fullReport));
            android.widget.Toast.makeText(this, "Полный отчёт HFSX скопирован",
                android.widget.Toast.LENGTH_SHORT).show();
        } catch (Exception e) {
            setStatus("Не удалось прочитать полный отчёт HFSX: " + e.getMessage());
        }
    }

    private volatile String lastDecmpfsType4Report = "";

    private void runDecmpfsType4Audit() {
        File forks = getResourceForkOutputDirectory();
        if (!new File(forks, "launchd.resource").isFile() ||
            !new File(forks, "dyld.resource").isFile() ||
            !new File(forks, "SpringBoard.resource").isFile()) {
            setStatus("Не найдены все три Resource Fork. Сначала выполни извлечение HFSX.");
            return;
        }
        setStatus("Проверяю таблицы блоков и распаковываю decmpfs Type 4…");
        worker.execute(() -> {
            try {
                File mediaRoot = forks.getParentFile();
                File recovered = new File(mediaRoot, "Recovered");
                File reports = new File(mediaRoot, "Reports");
                lastDecmpfsType4Report = DecmpfsType4Decoder.inspectAndDecode(
                    forks, recovered, reports);
                setStatus(lastDecmpfsType4Report);
            } catch (Exception e) {
                lastDecmpfsType4Report = "ОШИБКА DECMPFS TYPE 4\\n" + e.getMessage();
                setStatus(lastDecmpfsType4Report);
            }
        });
    }

    private void copyDecmpfsType4Report() {
        if (lastDecmpfsType4Report == null || lastDecmpfsType4Report.isEmpty()) {
            setStatus("Отчёт decmpfs ещё не создан.");
            return;
        }
        android.content.ClipboardManager clipboard =
            (android.content.ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
        clipboard.setPrimaryClip(android.content.ClipData.newPlainText(
            "OldiOS-Android decmpfs Type 4", lastDecmpfsType4Report));
        android.widget.Toast.makeText(this, "Отчёт decmpfs скопирован",
            android.widget.Toast.LENGTH_SHORT).show();
    }

    private void runRootFsInspection() {
        if (rootFsInspectionRunning) {
            setStatus("Проверка RootFS уже выполняется.");
            return;
        }
        File root = new File(getFilesDir(), "firmware/rootfs-extracted");
        if (!root.isDirectory()) {
            setStatus("Сначала выполни извлечение HFSX RootFS.");
            return;
        }
        rootFsInspectionRunning = true;
        lastRootFsReport = "";
        if (rootFsCopyButton != null) rootFsCopyButton.setEnabled(false);
        if (rootFsRows != null) {
            rootFsRows.removeAllViews();
            addText(rootFsRows, "Сканирую файлы, каталоги и заголовки Mach-O…", 13, MUTED, false);
        }
        worker.execute(() -> {
            try {
                RootFsInspector.Result result = RootFsInspector.inspect(root);
                lastRootFsReport = result.report;
                runOnUiThread(() -> {
                    if (rootFsRows != null) {
                        rootFsRows.removeAllViews();
                        for (RootFsInspector.Check check : result.checks) {
                            int color = "OK".equals(check.status) ? GREEN :
                                ("WARNING".equals(check.status) ? AMBER : RED);
                            addText(rootFsRows, ("OK".equals(check.status) ? "✓ " :
                                ("WARNING".equals(check.status) ? "! " : "✕ ")) +
                                check.name + " · " + check.detail, 13, color, false);
                        }
                    }
                    if (rootFsCopyButton != null) rootFsCopyButton.setEnabled(true);
                    setStatus(result.report);
                });
            } catch (Exception e) {
                lastRootFsReport = "ОШИБКА ПРОВЕРКИ ROOTFS\\n" + e.getMessage();
                runOnUiThread(() -> {
                    if (rootFsRows != null) {
                        rootFsRows.removeAllViews();
                        addText(rootFsRows, "✕ Проверка RootFS не завершена", 13, RED, false);
                    }
                    if (rootFsCopyButton != null) rootFsCopyButton.setEnabled(true);
                    setStatus(lastRootFsReport);
                });
            } finally {
                rootFsInspectionRunning = false;
            }
        });
    }

    private void exportHardlinkAudit() {
        File audit = new File(getFilesDir(),
            "firmware/rootfs-extracted/.oldios-hardlink-audit.tsv");
        if (!audit.isFile()) {
            setStatus("Файл Hardlink Audit не найден. Сначала извлеки HFSX RootFS.");
            return;
        }
        Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("text/tab-separated-values");
        intent.putExtra(Intent.EXTRA_TITLE, "oldios-hardlink-audit.tsv");
        try {
            startActivityForResult(intent, EXPORT_HARDLINK_AUDIT_REQUEST);
        } catch (Exception e) {
            setStatus("Не удалось открыть сохранение файла: " + e.getMessage());
        }
    }

    private void exportHardlinkAuditTo(Uri destination) {
        File source = new File(getFilesDir(),
            "firmware/rootfs-extracted/.oldios-hardlink-audit.tsv");
        worker.execute(() -> {
            try {
                if (!source.isFile()) throw new Exception("Файл Hardlink Audit больше не существует.");
                try (InputStream in = new FileInputStream(source);
                     java.io.OutputStream out = getContentResolver().openOutputStream(destination, "wt")) {
                    if (out == null) throw new Exception("Android не открыл файл для записи.");
                    byte[] buffer = new byte[32768];
                    int count;
                    while ((count = in.read(buffer)) != -1) out.write(buffer, 0, count);
                    out.flush();
                }
                setStatus("Hardlink Audit сохранён. Теперь прикрепи oldios-hardlink-audit.tsv в чат.");
            } catch (Exception e) {
                setStatus("Ошибка экспорта Hardlink Audit: " + e.getMessage());
            }
        });
    }

    private void copyRelevantHardlinkAudit() {
        File audit = new File(getFilesDir(),
            "firmware/rootfs-extracted/.oldios-hardlink-audit.tsv");
        if (!audit.isFile()) {
            setStatus("Hardlink Audit не найден. Сначала извлеки HFSX RootFS.");
            return;
        }
        worker.execute(() -> {
            StringBuilder selected = new StringBuilder();
            int matches = 0;
            String[] terms = {"libFontStreams", "libJBIG2", "libRIP", "IOKit",
                "GPUSupport", "libMatch", "libexslt"};
            try (java.io.BufferedReader reader = new java.io.BufferedReader(
                    new java.io.InputStreamReader(new FileInputStream(audit),
                        java.nio.charset.StandardCharsets.UTF_8))) {
                String line;
                boolean header = true;
                while ((line = reader.readLine()) != null) {
                    if (header) {
                        selected.append(line).append('\n');
                        header = false;
                        continue;
                    }
                    String[] columns = line.split("\\t", -1);
                    String decodedPath = columns.length > 0 ? columns[0] : "";
                    try {
                        decodedPath = new String(android.util.Base64.decode(
                            decodedPath, android.util.Base64.DEFAULT),
                            java.nio.charset.StandardCharsets.UTF_8);
                    } catch (Exception ignored) {}
                    boolean relevant = false;
                    for (String term : terms) {
                        if (decodedPath.contains(term) || line.contains(term)) {
                            relevant = true;
                            break;
                        }
                    }
                    if (relevant) {
                        selected.append(line).append('\n');
                        matches++;
                    }
                }
                if (matches == 0) {
                    setStatus("Совпадений в Hardlink Audit нет. Скопируй полный RootFS отчёт.");
                    return;
                }
                final int copiedMatches = matches;
                final String result = "HARDLINK AUDIT · СТРОКИ ПО ПРОБЛЕМНЫМ ССЫЛКАМ\n" +
                    "Совпадений: " + copiedMatches + "\n" + selected;
                runOnUiThread(() -> {
                    android.content.ClipboardManager clipboard =
                        (android.content.ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
                    clipboard.setPrimaryClip(android.content.ClipData.newPlainText(
                        "OldiOS Hardlink Audit", result));
                    android.widget.Toast.makeText(this,
                        "Скопировано строк: " + copiedMatches, android.widget.Toast.LENGTH_LONG).show();
                });
            } catch (Exception e) {
                setStatus("Ошибка чтения Hardlink Audit: " + e.getMessage());
            }
        });
    }

    private void copyRootFsReport() {
        if (lastRootFsReport == null || lastRootFsReport.isEmpty()) {
            android.widget.Toast.makeText(this, "Отчёт RootFS пока пуст", android.widget.Toast.LENGTH_SHORT).show();
            return;
        }
        android.content.ClipboardManager clipboard =
            (android.content.ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
        clipboard.setPrimaryClip(android.content.ClipData.newPlainText(
            "OldiOS-Android RootFS inspection", lastRootFsReport));
        android.widget.Toast.makeText(this, "Отчёт RootFS скопирован", android.widget.Toast.LENGTH_SHORT).show();
    }

    private void inspectDecryptedRootDmg() {
        File image = new File(getFilesDir(), "firmware/extracted/048-2613-005.decrypted.dmg");
        if (!image.isFile()) {
            setStatus("Сначала расшифруй 048-2613-005.dmg.");
            return;
        }
        worker.execute(() -> {
            try {
                setStatus(UdifInspector.inspect(image));
            } catch (Exception e) {
                setStatus("ОШИБКА ДИАГНОСТИКИ UDIF / BLKX\n" + e.getMessage());
            }
        });
    }

    private void inspectHfsxRootDmg() {
        File image = new File(getFilesDir(), "firmware/extracted/048-2613-005.decrypted.dmg");
        if (!image.isFile()) {
            setStatus("Сначала расшифруй 048-2613-005.dmg.");
            return;
        }
        worker.execute(() -> {
            try {
                setStatus(UdifInspector.inspectHfsx(image));
            } catch (Exception e) {
                setStatus("ОШИБКА ПРОВЕРКИ HFSX\\n" + e.getMessage());
            }
        });
    }


    private void inspectCatalogRecords() {
        File image = new File(getFilesDir(), "firmware/extracted/048-2613-005.decrypted.dmg");
        if (!image.isFile()) {
            setStatus("Сначала расшифруй 048-2613-005.dmg.");
            return;
        }
        setStatus("Разбираю записи Catalog: папки, файлы и thread-записи…");
        worker.execute(() -> {
            try {
                setStatus(UdifInspector.inspectCatalogRecords(image));
            } catch (Exception e) {
                setStatus("ОШИБКА РАЗБОРА CATALOG RECORDS\\n" + e.getMessage());
            }
        });
    }

    private void inspectCatalogLeaves() {
        File image = new File(getFilesDir(), "firmware/extracted/048-2613-005.decrypted.dmg");
        if (!image.isFile()) {
            setStatus("Сначала расшифруй 048-2613-005.dmg.");
            return;
        }
        setStatus("Читаю leaf-узлы Catalog B-tree и проверяю связи…");
        worker.execute(() -> {
            try {
                setStatus(UdifInspector.inspectCatalogLeaves(image));
            } catch (Exception e) {
                setStatus("ОШИБКА ПРОВЕРКИ CATALOG LEAF-ЦЕПОЧКИ\\n" + e.getMessage());
            }
        });
    }

    private void inspectCatalogBtree() {
        File image = new File(getFilesDir(), "firmware/extracted/048-2613-005.decrypted.dmg");
        if (!image.isFile()) {
            setStatus("Сначала расшифруй 048-2613-005.dmg.");
            return;
        }
        setStatus("Читаю Catalog fork и проверяю B-tree…");
        worker.execute(() -> {
            try {
                setStatus(UdifInspector.inspectCatalogBtree(image));
            } catch (Exception e) {
                setStatus("ОШИБКА ПРОВЕРКИ CATALOG B-TREE\n" + e.getMessage());
            }
        });
    }

    private void decryptRootDmg() {
        String device = deviceField == null ? "" : deviceField.getText().toString().trim();
        if (!"iPhone4,1".equals(device)) {
            setStatus("Встроенный firmware key настроен только для iPhone4,1 · iOS 6.1.3 · build 10B329.");
            return;
        }
        File extracted = new File(getFilesDir(), "firmware/extracted/048-2613-005.dmg");
        if (!extracted.isFile()) {
            setStatus("Сначала распакуй IPSW. Нужен файл 048-2613-005.dmg.");
            return;
        }
        worker.execute(() -> {
            File output = new File(extracted.getParentFile(), "048-2613-005.decrypted.dmg");
            try {
                long required = extracted.length() + 32L * 1024 * 1024;
                StatFs fs = new StatFs(getFilesDir().getAbsolutePath());
                if (fs.getAvailableBytes() < required) {
                    throw new Exception("Недостаточно свободного места. Нужно примерно " + formatBytes(required) + ".");
                }
                setStatus("Проверяю encrcdsa v2 и запускаю расшифровку RootFS…");
                final String firmwareKey = "d4685a3c01a0b6f762350191d98b8964d4c7af349aa84bacef828be9683514ccf44a8426";
                String report = DmgV2Decryptor.decryptFirmware(extracted, output, firmwareKey, (done, total) -> {
                    int pct = (int) Math.min(1000, done * 1000 / total);
                    runOnUiThread(() -> {
                        if (progress != null) progress.setProgress(pct);
                        if (status != null) status.setText("Расшифровка encrcdsa v2: " + (pct / 10) + "% · " + formatBytes(done) + " / " + formatBytes(total));
                    });
                });
                setStatus(report);
            } catch (Exception e) {
                if (output.exists()) output.delete();
                setStatus("ОШИБКА РАСШИФРОВКИ ENCRCDSA V2\n" + e.getMessage() + "\nИсходный DMG не изменён. Неудачный результат удалён.");
            }
        });
    }
    private byte[] readFully(InputStream in) throws Exception {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        byte[] b = new byte[8192]; int n;
        while ((n = in.read(b)) != -1) out.write(b, 0, n);
        return out.toByteArray();
    }

    private void checkForUpdates() {
        setStatusIfHome("Проверяю GitHub Pre-releases…");
        worker.execute(() -> {
            try {
                HttpURLConnection c = (HttpURLConnection) new URL("https://api.github.com/repos/borissandro23-sys/OldiOS-Android/releases?per_page=20").openConnection();
                c.setConnectTimeout(12000); c.setReadTimeout(15000);
                c.setRequestProperty("Accept", "application/vnd.github+json");
                try (InputStream in = c.getInputStream()) {
                    JSONArray releases = new JSONArray(new String(readFully(in), java.nio.charset.StandardCharsets.UTF_8));
                    JSONObject release = null;
                    String newestPublishedAt = "";
                    for (int i = 0; i < releases.length(); i++) {
                        JSONObject candidate = releases.getJSONObject(i);
                        if (!candidate.optBoolean("prerelease")) continue;
                        String publishedAt = candidate.optString("published_at",
                            candidate.optString("created_at", ""));
                        if (release == null || publishedAt.compareTo(newestPublishedAt) > 0) {
                            release = candidate;
                            newestPublishedAt = publishedAt;
                        }
                    }
                    if (release == null) { setStatusIfHome("Пока нет опубликованных Pre-releases."); return; }
                    String tag = release.optString("tag_name", "");
                    String version = tag.startsWith("v") || tag.startsWith("V") ? tag.substring(1) : tag;
                    if (version.equals(BuildConfig.VERSION_NAME)) {
                        setStatusIfHome("Установлена последняя тестовая версия " + tag + ".");
                        return;
                    }
                    String apk = null;
                    JSONArray assets = release.optJSONArray("assets");
                    if (assets != null) for (int i = 0; i < assets.length(); i++) {
                        JSONObject asset = assets.getJSONObject(i);
                        if (asset.optString("name").endsWith(".apk")) { apk = asset.optString("browser_download_url"); break; }
                    }
                    JSONObject found = release;
                    String link = apk;
                    runOnUiThread(() -> new AlertDialog.Builder(this)
                        .setTitle("Доступен Pre-release " + tag)
                        .setMessage(found.optString("body", "Доступна тестовая сборка.") +
                            (link == null ? "\nAPK ещё не прикреплён." : "\nМожно открыть APK для загрузки."))
                        .setPositiveButton(link == null ? "Открыть релиз" : "Скачать APK", (d, w) -> {
                            String target = link == null ? found.optString("html_url") : link;
                            if (!target.isEmpty()) startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(target)));
                        }).setNegativeButton("Позже", null).show());
                } finally { c.disconnect(); }
            } catch (Exception e) { setStatusIfHome("Не удалось проверить обновления: " + e.getMessage()); }
        });
    }

    private void setStatusIfHome(String value) {
        runOnUiThread(() -> { if ("home".equals(screen) && status != null) status.setText(value); });
    }

    @Override protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (resultCode != RESULT_OK || data == null) return;
        if (requestCode == EXPORT_HARDLINK_AUDIT_REQUEST) {
            if (data.getData() != null) exportHardlinkAuditTo(data.getData());
            return;
        }
        if (requestCode == PICK_IPSW_REQUEST) {
            if (data.getData() != null) importIpsw(data.getData());
            return;
        }
        if (requestCode == PICK_DYLIB_REQUEST) {
            inspectSelectedDylibs(data);
            return;
        }
        if (requestCode != PICK_MACHO_REQUEST || data.getData() == null) return;

        Uri selected = data.getData();
        lastKernelReport = "";
        setKernelStatus("Копирую выбранный файл в кеш приложения…");
        worker.execute(() -> {
            File temp = new File(getCacheDir(), "ikernel6-selected.macho");
            try (InputStream in = getContentResolver().openInputStream(selected)) {
                if (in == null) throw new Exception("Не удалось открыть выбранный файл.");
                try (FileOutputStream out = new FileOutputStream(temp)) {
                    byte[] buffer = new byte[64 * 1024];
                    long total = 0;
                    int count;
                    while ((count = in.read(buffer)) != -1) {
                        total += count;
                        if (total > 128L * 1024 * 1024)
                            throw new Exception("Размер Mach-O превышает лимит 128 МБ.");
                        out.write(buffer, 0, count);
                    }
                }
                setKernelStatus("Проверяю заголовок, сегменты и ARM-контекст…");
                String report = NativeRuntime.inspectExecutable(temp.getAbsolutePath());
                lastKernelReport = report;
                if (kernelCopyButton != null) runOnUiThread(() -> kernelCopyButton.setEnabled(true));
                setKernelStatus(report);
            } catch (Exception e) {
                temp.delete();
                setKernelStatus("Ошибка загрузки Mach-O: " + e.getMessage());
            }
        });
    }

    private void inspectSelectedDylibs(Intent data) {
        if (lastKernelReport.isEmpty()) {
            setKernelStatus("Сначала выбери основной Mach-O файл.");
            return;
        }
        setKernelStatus("Проверяю выбранные dylib…");
        worker.execute(() -> {
            StringBuilder report = new StringBuilder("DYLD · ПРОВЕРКА БИБЛИОТЕК\\n");
            int count = 0;
            try {
                if (data.getClipData() != null) {
                    android.content.ClipData clip = data.getClipData();
                    for (int i = 0; i < clip.getItemCount(); i++) {
                        Uri uri = clip.getItemAt(i).getUri();
                        report.append(inspectDylibUri(uri)).append("\\n");
                        count++;
                    }
                } else if (data.getData() != null) {
                    report.append(inspectDylibUri(data.getData())).append("\\n");
                    count++;
                }
                if (count == 0) report.append("Файлы не выбраны.");
                report.append("\\nПроверены заголовки и тип MH_DYLIB. Relocation и symbol binding пока не выполняются.");
                lastKernelReport += "\\n\\n" + report;
                setKernelStatus(lastKernelReport);
            } catch (Exception e) {
                setKernelStatus("Ошибка проверки dylib: " + e.getMessage());
            }
        });
    }

    private String inspectDylibUri(Uri uri) throws Exception {
        File temp = new File(getCacheDir(), "ikernel6-dylib-check.macho");
        try (InputStream in = getContentResolver().openInputStream(uri);
             FileOutputStream out = new FileOutputStream(temp)) {
            if (in == null) throw new Exception("Не удалось открыть выбранный файл.");
            byte[] buffer = new byte[32768];
            long total = 0;
            int n;
            while ((n = in.read(buffer)) != -1) {
                total += n;
                if (total > 128L * 1024 * 1024) throw new Exception("Файл больше 128 МБ.");
                out.write(buffer, 0, n);
            }
        }
        String result = NativeRuntime.inspectDylib(temp.getAbsolutePath());
        temp.delete();
        return uri.getLastPathSegment() + ": " + result;
    }

    @Override public void onBackPressed() {
        if (!"home".equals(screen)) showHome();
        else super.onBackPressed();
    }

    @Override protected void onDestroy() {
        worker.shutdownNow();
        super.onDestroy();
    }
}