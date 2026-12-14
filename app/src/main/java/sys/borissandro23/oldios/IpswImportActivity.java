package sys.borissandro23.oldios;

import android.app.Activity;
import android.content.Intent;
import android.database.Cursor;
import android.net.Uri;
import android.os.Bundle;
import android.os.StatFs;
import android.provider.OpenableColumns;
import android.view.Gravity;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.util.Locale;

public class IpswImportActivity extends Activity {
    private TextView message;
    private Button openApp;

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().setStatusBarColor(0xFF10141D);
        getWindow().setNavigationBarColor(0xFF10141D);
        showUi("Получаю IPSW…", false);
        Uri uri = getIncomingUri(getIntent());
        if (uri == null) {
            showUi("Не удалось получить файл. Поделись именно скачанным файлом .ipsw.", false);
            return;
        }
        new Thread(() -> importFile(uri)).start();
    }

    private Uri getIncomingUri(Intent intent) {
        if (intent == null) return null;
        String action = intent.getAction();
        if (Intent.ACTION_SEND.equals(action)) {
            if (android.os.Build.VERSION.SDK_INT >= 33)
                return intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri.class);
            //noinspection deprecation
            return (Uri) intent.getParcelableExtra(Intent.EXTRA_STREAM);
        }
        if (Intent.ACTION_VIEW.equals(action)) return intent.getData();
        return null;
    }

    private String displayName(Uri uri) {
        if ("content".equalsIgnoreCase(uri.getScheme())) {
            try (Cursor cursor = getContentResolver().query(uri,
                    new String[]{OpenableColumns.DISPLAY_NAME}, null, null, null)) {
                if (cursor != null && cursor.moveToFirst()) {
                    int column = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                    if (column >= 0) return cursor.getString(column);
                }
            } catch (Exception ignored) { }
        }
        String segment = uri.getLastPathSegment();
        return segment == null ? "firmware.ipsw" : segment;
    }

    private void importFile(Uri uri) {
        File destination = null;
        try {
            String name = displayName(uri);
            name = name == null ? "" : name.replaceAll("[^A-Za-z0-9._-]", "_");
            if (!name.toLowerCase(Locale.US).endsWith(".ipsw"))
                throw new Exception("Файл должен иметь расширение .ipsw. Получено: " + name);

            File directory = new File(getFilesDir(), "firmware");
            if (!directory.exists() && !directory.mkdirs())
                throw new Exception("Не удалось создать папку firmware.");

            String base = name.substring(0, name.length() - 5);
            destination = new File(directory, name);
            int suffix = 1;
            while (destination.exists()) {
                destination = new File(directory, base + "-" + suffix++ + ".ipsw");
            }

            StatFs storage = new StatFs(getFilesDir().getAbsolutePath());
            long free = storage.getAvailableBytes();
            setMessage("Импортирую " + name + "…\nСвободно: " + formatBytes(free));

            try (InputStream input = new BufferedInputStream(getContentResolver().openInputStream(uri));
                 BufferedOutputStream output = new BufferedOutputStream(new FileOutputStream(destination))) {
                if (input == null) throw new Exception("Android не предоставил доступ к файлу.");
                byte[] buffer = new byte[256 * 1024];
                long copied = 0;
                int count;
                while ((count = input.read(buffer)) != -1) {
                    copied += count;
                    if (copied > free - 32L * 1024 * 1024)
                        throw new Exception("Недостаточно свободного места для копирования IPSW.");
                    output.write(buffer, 0, count);
                    if (copied % (16L * 1024 * 1024) < buffer.length)
                        setMessage("Импортирую " + name + "…\nСкопировано: " + formatBytes(copied));
                }
                output.flush();
                if (copied == 0) throw new Exception("Получен пустой файл.");
            }
            File imported = destination;
            runOnUiThread(() -> {
                showUi("✓ IPSW добавлен в OldiOS-Android.\n\nФайл: " + imported.getName() +
                    "\nРазмер: " + formatBytes(imported.length()) +
                    "\n\nОн сохранён во внутренней папке приложения и будет доступен на этапе «Подготовка IPSW».",
                    true);
                Toast.makeText(this, "IPSW импортирован", Toast.LENGTH_LONG).show();
            });
        } catch (Exception e) {
            if (destination != null && destination.exists()) destination.delete();
            setMessage("Ошибка импорта IPSW: " + e.getMessage());
        }
    }

    private String formatBytes(long bytes) {
        if (bytes < 1024) return bytes + " Б";
        double value = bytes;
        String[] units = {"КБ", "МБ", "ГБ", "ТБ"};
        int index = -1;
        do { value /= 1024.0; index++; } while (value >= 1024 && index < units.length - 1);
        return String.format(Locale.US, "%.2f %s", value, units[index]);
    }

    private void setMessage(String value) {
        runOnUiThread(() -> {
            if (message != null) message.setText(value);
        });
    }

    private void showUi(String text, boolean success) {
        runOnUiThread(() -> {
            LinearLayout root = new LinearLayout(this);
            root.setOrientation(LinearLayout.VERTICAL);
            root.setGravity(Gravity.CENTER_VERTICAL);
            root.setPadding(48, 32, 48, 32);
            root.setBackgroundColor(0xFF10141D);

            TextView title = new TextView(this);
            title.setText("OldiOS-Android");
            title.setTextSize(25);
            title.setTextColor(0xFFF3F5F8);
            title.setTypeface(null, android.graphics.Typeface.BOLD);
            root.addView(title);

            message = new TextView(this);
            message.setText(text);
            message.setTextSize(15);
            message.setTextColor(0xFFADB8C7);
            message.setPadding(0, 20, 0, 20);
            root.addView(message);

            openApp = new Button(this);
            openApp.setText("Открыть OldiOS-Android");
            openApp.setAllCaps(false);
            openApp.setEnabled(success);
            openApp.setOnClickListener(v -> {
                Intent launch = getPackageManager().getLaunchIntentForPackage(getPackageName());
                if (launch != null) startActivity(launch);
                finish();
            });
            root.addView(openApp);
            setContentView(root);
        });
    }
}
