package sys.borissandro23.oldios;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.File;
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

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        buildUi();
        checkForUpdates();
    }

    private void buildUi() {
        ScrollView scroll = new ScrollView(this);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(24, 28, 24, 24);
        scroll.addView(root);

        TextView heading = new TextView(this);
        heading.setText("OldiOS-Android");
        heading.setTextSize(26);
        root.addView(heading);

        TextView subtitle = new TextView(this);
        subtitle.setText("Experimental legacy iOS runtime");
        subtitle.setTextSize(14);
        root.addView(subtitle);

        Button update = new Button(this);
        update.setText("Проверить обновления приложения");
        update.setOnClickListener(v -> checkForUpdates());
        root.addView(update);

        TextView firmwareTitle = new TextView(this);
        firmwareTitle.setText("\nПрошивки IPSW");
        firmwareTitle.setTextSize(20);
        root.addView(firmwareTitle);

        deviceField = new EditText(this);
        deviceField.setSingleLine(true);
        deviceField.setText("iPhone4,1");
        deviceField.setHint("Идентификатор устройства, например iPhone4,1");
        root.addView(deviceField);

        Button search = new Button(this);
        search.setText("Найти прошивки");
        search.setOnClickListener(v -> findFirmwares());
        root.addView(search);

        Button download = new Button(this);
        download.setText("Скачать выбранную IPSW");
        download.setOnClickListener(v -> downloadSelected());
        root.addView(download);

        Button extract = new Button(this);
        extract.setText("Распаковать IPSW");
        extract.setOnClickListener(v -> extractIpsw());
        root.addView(extract);

        status = new TextView(this);
        status.setText("\nГотово. Укажи идентификатор устройства.");
        status.setTextIsSelectable(true);
        root.addView(status);

        setContentView(scroll);
    }

    private void setStatus(String text) {
        runOnUiThread(() -> status.setText(text));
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
                    byte[] data = readFully(in);
                    JSONObject response = new JSONObject(new String(data, java.nio.charset.StandardCharsets.UTF_8));
                    JSONArray all = response.optJSONArray("firmwares");
                    if (all == null || all.length() == 0) throw new Exception("Список прошивок пуст.");

                    // This build intentionally supports downloading iOS 6.1.3 only.
                    JSONArray onlyIos613 = new JSONArray();
                    for (int i = 0; i < all.length(); i++) {
                        JSONObject firmware = all.getJSONObject(i);
                        if ("6.1.3".equals(firmware.optString("version"))) {
                            onlyIos613.put(firmware);
                        }
                    }
                    if (onlyIos613.length() == 0) {
                        throw new Exception("Для устройства " + device + " в каталоге не найдена IPSW iOS 6.1.3.");
                    }

                    firmwares = onlyIos613;
                    StringBuilder out = new StringBuilder("Доступна только iOS 6.1.3. Найдено вариантов: ")
                        .append(firmwares.length()).append("\n");
                    int shown = firmwares.length();
                    for (int i = 0; i < shown; i++) {
                        JSONObject fw = all.getJSONObject(i);
                        out.append(i + 1).append(". iOS ").append(fw.optString("version"))
                           .append(" (").append(fw.optString("buildid")).append(")")
                           .append(fw.optBoolean("signed") ? " • подписана" : "")
                           .append("\n");
                    }
                    out.append("\nВведи номер нужной версии в следующем окне.");
                    setStatus(out.toString());
                    runOnUiThread(() -> chooseFirmware(shown));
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
                        + "Размер: " + fw.optLong("filesize") + " байт\n"
                        + "SHA-1: " + fw.optString("sha1sum") + "\nНажми «Скачать выбранную IPSW».");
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
                if (!"6.1.3".equals(fw.optString("version"))) {
                    throw new Exception("Разрешена загрузка только iOS 6.1.3.");
                }
                URL url = new URL(fw.getString("url"));
                String host = url.getHost().toLowerCase();
                if (!host.equals("apple.com") && !host.endsWith(".apple.com")) {
                    throw new Exception("Ссылка не ведёт на домен Apple: " + host);
                }
                File dir = new File(getFilesDir(), "firmware");
                if (!dir.exists() && !dir.mkdirs()) throw new Exception("Не удалось создать папку прошивок.");
                String version = fw.optString("version", "unknown").replaceAll("[^A-Za-z0-9._-]", "_");
                File target = new File(dir, version + ".ipsw");
                setStatus("Скачивание iOS " + version + "…");
                HttpURLConnection c = (HttpURLConnection) url.openConnection();
                c.setConnectTimeout(20000);
                c.setReadTimeout(60000);
                c.setInstanceFollowRedirects(true);
                long expected = fw.optLong("filesize", -1);
                try (InputStream in = new BufferedInputStream(c.getInputStream());
                     FileOutputStream out = new FileOutputStream(target)) {
                    String finalHost = c.getURL().getHost().toLowerCase();
                    if (!finalHost.equals("apple.com") && !finalHost.endsWith(".apple.com")) {
                        throw new Exception("Перенаправление на посторонний домен запрещено: " + finalHost);
                    }
                    byte[] buffer = new byte[1024 * 1024];
                    long total = 0;
                    int count;
                    while ((count = in.read(buffer)) != -1) {
                        out.write(buffer, 0, count);
                        total += count;
                        if (expected > 0) {
                            long done = total * 100 / expected;
                            setStatus("Скачивание iOS " + version + ": " + done + "%");
                        }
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
                setStatus("Загрузка завершена. Проверка размера и SHA-1 пройдена.\nФайл: " + target.getAbsolutePath()
                    + "\nТеперь можно распаковать IPSW.");
            } catch (Exception e) {
                setStatus("Ошибка загрузки: " + e.getMessage());
            }
        });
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
        try (InputStream in = new BufferedInputStream(new java.io.FileInputStream(file))) {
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
            try (ZipInputStream zip = new ZipInputStream(new BufferedInputStream(new java.io.FileInputStream(downloadedIpsw)))) {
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
                    + "\nРаспаковано: " + total + " байт\nПапка: " + destination.getAbsolutePath()
                    + "\nФорматы DMG/AEA/APFS требуют отдельного обработчика.");
            } catch (Exception e) {
                setStatus("Ошибка распаковки: " + e.getMessage());
            }
        });
    }

    private void checkForUpdates() {
        setStatus("Автоматически проверяю обновления приложения…");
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
                    String latestVersion = latest.startsWith("v") || latest.startsWith("V")
                        ? latest.substring(1) : latest;
                    String installedVersion = BuildConfig.VERSION_NAME;
                    if (!latestVersion.isEmpty() && !latestVersion.equals(installedVersion)) {
                        final String link = apkUrl;
                        runOnUiThread(() -> new AlertDialog.Builder(this)
                            .setTitle("Доступна версия " + latest)
                            .setMessage(release.optString("body", "Есть новое обновление.") +
                                (link == null ? "\nAPK пока не прикреплён к релизу." : "\nОткрой ссылку для загрузки APK."))
                            .setPositiveButton(link == null ? "Открыть релиз" : "Скачать APK", (d, w) -> {
                                String target = link == null ? release.optString("html_url") : link;
                                if (!target.isEmpty()) startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(target)));
                            }).setNegativeButton("Позже", null).show());
                    } else {
                        setStatus("Приложение актуально. Автоматическая проверка обновлений выполнена.");
                    }
                } finally {
                    c.disconnect();
                }
            } catch (Exception ignored) {
                // Update checks are best-effort; the app remains usable offline.
            }
        });
    }

    @Override protected void onDestroy() {
        worker.shutdownNow();
        super.onDestroy();
    }
}
