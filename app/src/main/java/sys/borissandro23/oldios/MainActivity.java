package sys.borissandro23.oldios;

import android.app.Activity;
import android.app.ActivityManager;
import android.app.AlertDialog;
import android.content.Intent;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.os.StatFs;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.security.MessageDigest;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

public class MainActivity extends Activity {
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private TextView status;
    private EditText deviceField;
    private JSONArray firmwares = new JSONArray();
    private int selectedFirmware = -1;
    private File downloadedIpsw;
    private String currentScreen = "home";

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        showHome();
        checkForUpdates();
    }

    private LinearLayout createPage(String title, String subtitle) {
        ScrollView scroll = new ScrollView(this);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(24, 28, 24, 24);
        scroll.addView(root);

        TextView heading = new TextView(this);
        heading.setText(title);
        heading.setTextSize(25);
        root.addView(heading);

        TextView description = new TextView(this);
        description.setText(subtitle);
        description.setTextSize(14);
        root.addView(description);

        Button back = new Button(this);
        back.setText("← На главную");
        back.setOnClickListener(v -> showHome());
        root.addView(back);

        setContentView(scroll);
        return root;
    }

    private Button addButton(LinearLayout root, String label, View.OnClickListener action) {
        Button button = new Button(this);
        button.setText(label);
        button.setOnClickListener(action);
        root.addView(button);
        return button;
    }

    private TextView addStatus(LinearLayout root, String initial) {
        TextView view = new TextView(this);
        view.setText(initial);
        view.setTextIsSelectable(true);
        view.setTextSize(14);
        root.addView(view);
        return view;
    }

    private void showHome() {
        currentScreen = "home";
        LinearLayout root = createPage("OldiOS-Android", "Экспериментальная среда для старых версий iOS");

        TextView section = new TextView(this);
        section.setText("\nВыбери раздел");
        section.setTextSize(19);
        root.addView(section);

        addButton(root, "1. Проверка железа", v -> showHardwareScreen());
        addButton(root, "2. Установка и распаковка IPSW", v -> showFirmwareScreen());
        addButton(root, "Проверить обновления приложения", v -> checkForUpdates());
        status = addStatus(root, "\nГотово.");
    }

    private void showHardwareScreen() {
        currentScreen = "hardware";
        LinearLayout root = createPage("Проверка железа", "Сведения об Android, Linux-ядре, процессоре и памяти");
        TextView report = addStatus(root, "Собираю сведения…");
        addButton(root, "Обновить проверку", v -> loadHardwareReport(report));
        loadHardwareReport(report);
    }

    private void loadHardwareReport(TextView report) {
        report.setText("Собираю сведения об устройстве…");
        worker.execute(() -> {
            StringBuilder out = new StringBuilder();
            try {
                android.system.StructUtsname uts = android.system.Os.uname();
                out.append("СИСТЕМА\n")
                    .append("Производитель: ").append(Build.MANUFACTURER).append("\n")
                    .append("Модель: ").append(Build.MODEL).append("\n")
                    .append("Устройство: ").append(Build.DEVICE).append("\n")
                    .append("Android: ").append(Build.VERSION.RELEASE)
                    .append(" (API ").append(Build.VERSION.SDK_INT).append(")\n")
                    .append("Сборка: ").append(Build.DISPLAY).append("\n\n")
                    .append("LINUX\n")
                    .append("Ядро: ").append(uts.release).append("\n")
                    .append("Версия ядра: ").append(uts.version).append("\n")
                    .append("Имя хоста: ").append(uts.nodename).append("\n")
                    .append("Архитектура ядра: ").append(uts.machine).append("\n\n")
                    .append("ПРОЦЕССОР\n")
                    .append("ABI устройства: ").append(Build.CPU_ABI).append("\n")
                    .append("Поддерживаемые ABI: ");
                if (Build.SUPPORTED_ABIS != null) {
                    for (int i = 0; i < Build.SUPPORTED_ABIS.length; i++) {
                        if (i > 0) out.append(", ");
                        out.append(Build.SUPPORTED_ABIS[i]);
                    }
                }
                out.append("\n");
                String cpuInfo = readSmallTextFile("/proc/cpuinfo", 12000);
                if (!cpuInfo.isEmpty()) out.append("\nДанные /proc/cpuinfo:\n").append(cpuInfo).append("\n");

                ActivityManager manager = (ActivityManager) getSystemService(ACTIVITY_SERVICE);
                ActivityManager.MemoryInfo memory = new ActivityManager.MemoryInfo();
                manager.getMemoryInfo(memory);
                out.append("\nОПЕРАТИВНАЯ ПАМЯТЬ\n")
                    .append("Всего доступно системе: ").append(formatBytes(memory.totalMem)).append("\n")
                    .append("Свободно сейчас: ").append(formatBytes(memory.availMem)).append("\n")
                    .append("Порог нехватки памяти: ").append(formatBytes(memory.threshold)).append("\n");

                StatFs data = new StatFs(getFilesDir().getAbsolutePath());
                out.append("\nХРАНИЛИЩЕ ПРИЛОЖЕНИЯ\n")
                    .append("Свободно: ").append(formatBytes(data.getAvailableBytes())).append("\n")
                    .append("Всего в разделе: ").append(formatBytes(data.getTotalBytes())).append("\n")
                    .append("\nПроверка только читает системную информацию. Root и изменение ядра не требуются.");
            } catch (Exception e) {
                out.append("\nНе удалось получить часть сведений: ").append(e.getMessage());
            }
            final String result = out.toString();
            runOnUiThread(() -> report.setText(result));
        });
    }

    private String readSmallTextFile(String path, int maxChars) {
        try (InputStream in = new FileInputStream(path)) {
            byte[] buffer = new byte[maxChars];
            int n = in.read(buffer);
            if (n <= 0) return "";
            return new String(buffer, 0, n, java.nio.charset.StandardCharsets.UTF_8);
        } catch (Exception ignored) {
            return "Нет доступа к файлу.";
        }
    }

    private String formatBytes(long bytes) {
        if (bytes < 1024) return bytes + " Б";
        double value = bytes;
        String[] units = {"КБ", "МБ", "ГБ", "ТБ"};
        int index = -1;
        do {
            value /= 1024.0;
            index++;
        } while (value >= 1024 && index < units.length - 1);
        return String.format(java.util.Locale.US, "%.2f %s", value, units[index]);
    }

    private void showFirmwareScreen() {
        currentScreen = "firmware";
        LinearLayout root = createPage("Установка и распаковка IPSW",
            "Загрузка и распаковка прошивки iOS 6.1.3 в хранилище приложения. Прошивка телефона не выполняется.");

        TextView label = new TextView(this);
        label.setText("\nИдентификатор устройства");
        root.addView(label);

        deviceField = new EditText(this);
        deviceField.setSingleLine(true);
        deviceField.setText("iPhone4,1");
        deviceField.setHint("Например, iPhone4,1");
        root.addView(deviceField);

        addButton(root, "Найти iOS 6.1.3", v -> findFirmwares());
        addButton(root, "Скачать выбранную IPSW", v -> downloadSelected());
        addButton(root, "Распаковать IPSW", v -> extractIpsw());
        status = addStatus(root, "\nСначала найди прошивку для устройства.");
    }

    private void setStatus(String text) {
        runOnUiThread(() -> {
            if (status != null) status.setText(text);
        });
    }

    private void findFirmwares() {
        String device = deviceField.getText().toString().trim();
        if (!device.matches("[A-Za-z0-9,]+")) {
            setStatus("Некорректный идентификатор устройства.");
            return;
        }
        setStatus("Получаю список прошивок для " + device + "…");
        worker.execute(() -> {
            try {
                URL url = new URL("https://api.ipsw.me/v4/device/" + device + "?type=ipsw");
                HttpURLConnection c = (HttpURLConnection) url.openConnection();
                c.setConnectTimeout(15000);
                c.setReadTimeout(20000);
                c.setRequestProperty("Accept", "application/json");
                try (InputStream in = c.getInputStream()) {
                    JSONObject response = new JSONObject(new String(readFully(in), java.nio.charset.StandardCharsets.UTF_8));
                    JSONArray all = response.optJSONArray("firmwares");
                    if (all == null || all.length() == 0) throw new Exception("Список прошивок пуст.");

                    JSONArray onlyIos613 = new JSONArray();
                    for (int i = 0; i < all.length(); i++) {
                        JSONObject firmware = all.getJSONObject(i);
                        if ("6.1.3".equals(firmware.optString("version"))) onlyIos613.put(firmware);
                    }
                    if (onlyIos613.length() == 0) {
                        throw new Exception("Для устройства " + device + " не найдена IPSW iOS 6.1.3.");
                    }

                    firmwares = onlyIos613;
                    selectedFirmware = -1;
                    StringBuilder out = new StringBuilder("Найдены варианты iOS 6.1.3: ")
                        .append(firmwares.length()).append("\n");
                    for (int i = 0; i < firmwares.length(); i++) {
                        JSONObject fw = firmwares.getJSONObject(i);
                        out.append(i + 1).append(". iOS ").append(fw.optString("version"))
                           .append(" (").append(fw.optString("buildid")).append(")")
                           .append(fw.optBoolean("signed") ? " • подписана" : " • не подписана")
                           .append("\n");
                    }
                    final int shown = firmwares.length();
                    runOnUiThread(() -> {
                        setStatus(out.toString());
                        chooseFirmware(shown);
                    });
                } finally {
                    c.disconnect();
                }
            } catch (Exception e) {
                setStatus("Ошибка поиска: " + e.getMessage());
            }
        });
    }

    private void chooseFirmware(int shown) {
        EditText number = new EditText(this);
        number.setInputType(android.text.InputType.TYPE_CLASS_NUMBER);
        number.setHint("Номер от 1 до " + shown);
        new AlertDialog.Builder(this).setTitle("Выбрать IPSW").setView(number)
            .setPositiveButton("Выбрать", (d, w) -> {
                try {
                    int n = Integer.parseInt(number.getText().toString()) - 1;
                    if (n < 0 || n >= shown) throw new NumberFormatException();
                    selectedFirmware = n;
                    JSONObject fw = firmwares.getJSONObject(n);
                    setStatus("Выбрано: iOS " + fw.optString("version") + " (" + fw.optString("buildid") + ")\n"
                        + "Размер: " + formatBytes(fw.optLong("filesize")) + "\n"
                        + "SHA-1: " + fw.optString("sha1sum") + "\nМожно скачивать.");
                } catch (Exception e) {
                    setStatus("Неверный номер версии.");
                }
            }).setNegativeButton("Отмена", null).show();
    }

    private void downloadSelected() {
        if (selectedFirmware < 0) {
            setStatus("Сначала найди и выбери прошивку.");
            return;
        }
        worker.execute(() -> {
            try {
                JSONObject fw = firmwares.getJSONObject(selectedFirmware);
                if (!"6.1.3".equals(fw.optString("version"))) throw new Exception("Разрешена загрузка только iOS 6.1.3.");
                URL url = new URL(fw.getString("url"));
                requireAppleHost(url.getHost());
                File dir = new File(getFilesDir(), "firmware");
                if (!dir.exists() && !dir.mkdirs()) throw new Exception("Не удалось создать папку прошивок.");
                File target = new File(dir, "iOS-6.1.3-" + fw.optString("buildid", "unknown") + ".ipsw");
                setStatus("Скачивание iOS 6.1.3…");
                HttpURLConnection c = (HttpURLConnection) url.openConnection();
                c.setConnectTimeout(20000);
                c.setReadTimeout(60000);
                c.setInstanceFollowRedirects(true);
                long expected = fw.optLong("filesize", -1);
                try (InputStream in = new BufferedInputStream(c.getInputStream());
                     FileOutputStream out = new FileOutputStream(target)) {
                    requireAppleHost(c.getURL().getHost());
                    byte[] buffer = new byte[1024 * 1024];
                    long total = 0;
                    int count;
                    while ((count = in.read(buffer)) != -1) {
                        out.write(buffer, 0, count);
                        total += count;
                        if (expected > 0) setStatus("Скачивание iOS 6.1.3: " + (total * 100 / expected) + "%");
                    }
                } finally {
                    c.disconnect();
                }
                if (expected > 0 && target.length() != expected) {
                    target.delete();
                    throw new Exception("Размер файла не совпал с каталогом IPSW.");
                }
                String expectedSha1 = fw.optString("sha1sum", "");
                if (!expectedSha1.isEmpty() && !sha1(target).equalsIgnoreCase(expectedSha1)) {
                    target.delete();
                    throw new Exception("SHA-1 не совпал. Файл удалён.");
                }
                downloadedIpsw = target;
                setStatus("Загрузка завершена. Размер и SHA-1 проверены.\nФайл: " + target.getAbsolutePath()
                    + "\nТеперь можно распаковать IPSW.");
            } catch (Exception e) {
                setStatus("Ошибка загрузки: " + e.getMessage());
            }
        });
    }

    private void requireAppleHost(String hostValue) throws Exception {
        String host = hostValue.toLowerCase(java.util.Locale.US);
        if (!host.equals("apple.com") && !host.endsWith(".apple.com")) {
            throw new Exception("Разрешены только серверы Apple. Получен домен: " + host);
        }
    }

    private byte[] readFully(InputStream in) throws Exception {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        int n;
        while ((n = in.read(buffer)) != -1) out.write(buffer, 0, n);
        return out.toByteArray();
    }

    private String sha1(File file) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-1");
        try (InputStream in = new BufferedInputStream(new FileInputStream(file))) {
            byte[] buffer = new byte[1024 * 1024];
            int n;
            while ((n = in.read(buffer)) != -1) digest.update(buffer, 0, n);
        }
        StringBuilder result = new StringBuilder();
        for (byte b : digest.digest()) result.append(String.format("%02x", b & 0xff));
        return result.toString();
    }

    private void extractIpsw() {
        if (downloadedIpsw == null || !downloadedIpsw.isFile()) {
            setStatus("Сначала скачай IPSW в приложении.");
            return;
        }
        worker.execute(() -> {
            File destination = new File(getFilesDir(), "firmware/extracted");
            if (!destination.exists() && !destination.mkdirs()) {
                setStatus("Не удалось создать папку распаковки.");
                return;
            }
            setStatus("Распаковка IPSW…");
            try (ZipInputStream zip = new ZipInputStream(new BufferedInputStream(new FileInputStream(downloadedIpsw)))) {
                byte[] buffer = new byte[256 * 1024];
                long total = 0;
                int entries = 0;
                ZipEntry entry;
                while ((entry = zip.getNextEntry()) != null) {
                    if (++entries > 200000) throw new Exception("Слишком много элементов в архиве.");
                    File output = new File(destination, entry.getName());
                    String root = destination.getCanonicalPath() + File.separator;
                    String canonical = output.getCanonicalPath();
                    if (!canonical.startsWith(root)) throw new Exception("Обнаружен небезопасный путь в архиве.");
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
                    if (entries % 100 == 0) setStatus("Распаковка IPSW… элементов: " + entries);
                }
                setStatus("Распаковка ZIP завершена.\nЭлементов: " + entries
                    + "\nРаспаковано: " + formatBytes(total) + "\nПапка: " + destination.getAbsolutePath()
                    + "\nВнутренние DMG/AEA/APFS пока не распаковываются.");
            } catch (Exception e) {
                setStatus("Ошибка распаковки: " + e.getMessage());
            }
        });
    }

    private void checkForUpdates() {
        worker.execute(() -> {
            try {
                URL url = new URL("https://api.github.com/repos/borissandro23-sys/OldiOS-Android/releases/latest");
                HttpURLConnection c = (HttpURLConnection) url.openConnection();
                c.setConnectTimeout(12000);
                c.setReadTimeout(15000);
                c.setRequestProperty("Accept", "application/vnd.github+json");
                try (InputStream in = c.getInputStream()) {
                    JSONObject release = new JSONObject(new String(readFully(in), java.nio.charset.StandardCharsets.UTF_8));
                    String latest = release.optString("tag_name", "");
                    JSONArray assets = release.optJSONArray("assets");
                    String apkUrl = null;
                    if (assets != null) for (int i = 0; i < assets.length(); i++) {
                        JSONObject asset = assets.getJSONObject(i);
                        if (asset.optString("name").endsWith(".apk")) {
                            apkUrl = asset.optString("browser_download_url");
                            break;
                        }
                    }
                    String latestVersion = latest.startsWith("v") || latest.startsWith("V") ? latest.substring(1) : latest;
                    if (!latestVersion.isEmpty() && !latestVersion.equals(BuildConfig.VERSION_NAME)) {
                        final String link = apkUrl;
                        runOnUiThread(() -> new AlertDialog.Builder(this)
                            .setTitle("Доступна версия " + latest)
                            .setMessage(release.optString("body", "Есть новое обновление.") +
                                (link == null ? "\nAPK пока не прикреплён к релизу." : "\nОткрой ссылку для загрузки APK."))
                            .setPositiveButton(link == null ? "Открыть релиз" : "Скачать APK", (d, w) -> {
                                String target = link == null ? release.optString("html_url") : link;
                                if (!target.isEmpty()) startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(target)));
                            }).setNegativeButton("Позже", null).show());
                    }
                } finally {
                    c.disconnect();
                }
            } catch (Exception ignored) {
                // App remains usable if update service is offline.
            }
        });
    }

    @Override public void onBackPressed() {
        if (!"home".equals(currentScreen)) showHome();
        else super.onBackPressed();
    }

    @Override protected void onDestroy() {
        worker.shutdownNow();
        super.onDestroy();
    }
}
