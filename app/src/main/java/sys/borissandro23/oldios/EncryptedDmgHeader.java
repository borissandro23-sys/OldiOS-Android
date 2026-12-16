package sys.borissandro23.oldios;

import java.io.File;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.util.Locale;

/**
 * Read-only diagnostics for Apple's encrcdsa encrypted DMG headers.
 * Supports reporting common fields and both legacy and table-based v2 layouts.
 * It does not derive keys or decrypt image data.
 */
public final class EncryptedDmgHeader {
    private EncryptedDmgHeader() {}

    public static String inspect(File file) throws Exception {
        try (RandomAccessFile in = new RandomAccessFile(file, "r")) {
            long length = in.length();
            if (length < 0x4C) throw new Exception("Файл короче минимального заголовка encrcdsa.");
            byte[] head = new byte[(int)Math.min(length, 0x360)];
            in.readFully(head);
            if (!"encrcdsa".equals(new String(head, 0, 8, StandardCharsets.US_ASCII))) {
                throw new Exception("Сигнатура encrcdsa не найдена.");
            }

            StringBuilder out = new StringBuilder();
            out.append("Файл: ").append(file.getName()).append("\n")
                .append("Размер файла: ").append(length).append(" байт\n")
                .append("Формат: encrcdsa v2\n")
                .append("Версия: ").append(u32(head, 0x08)).append("\n")
                .append("Размер IV: ").append(u32(head, 0x0C)).append("\n")
                .append("Поле 0x10: 0x").append(hex(u32(head, 0x10))).append("\n")
                .append("Поле 0x14: 0x").append(hex(u32(head, 0x14))).append("\n")
                .append("Поле 0x18: ").append(u32(head, 0x18)).append("\n")
                .append("UUID: ").append(hex(head, 0x24, 16)).append("\n")
                .append("Размер блока: ").append(u32(head, 0x34)).append(" байт\n")
                .append("Размер данных: ").append(u64(head, 0x38)).append(" байт\n")
                .append("Смещение данных: 0x").append(hex(u64(head, 0x40))).append("\n");

            long dataSize = u64(head, 0x38);
            long dataOffset = u64(head, 0x40);
            long blockSize = u32(head, 0x34);
            out.append("Проверка диапазона данных: ")
                .append(dataOffset >= 0 && dataSize >= 0 && dataOffset <= length &&
                    dataSize <= length - dataOffset ? "в пределах файла" : "требует проверки").append("\n");

            if (head.length >= 0x4C) {
                long count = u32(head, 0x48);
                out.append("\nВариант с таблицей записей ключей (современная раскладка)\n")
                    .append("Предполагаемое число записей: ").append(count).append("\n");
                if (count <= 64 && 0x4C + count * 20L <= head.length) {
                    for (int i = 0; i < count; i++) {
                        int p = 0x4C + i * 20;
                        long type = u32(head, p);
                        long offset = u64(head, p + 4);
                        long size = u64(head, p + 12);
                        boolean valid = offset >= 0 && size >= 0 && offset <= length && size <= length - offset;
                        out.append("Запись ").append(i).append(": тип=").append(type)
                            .append(", offset=0x").append(hex(offset))
                            .append(", size=").append(size)
                            .append(", диапазон=").append(valid ? "OK" : "вне файла").append("\n");
                    }
                } else {
                    out.append("Таблица не подтверждена: значение или длина не проходят проверку.\n");
                }
            }

            if (head.length >= 0x340) {
                out.append("\nКандидат на старую раскладку vfdecrypt v2\n")
                    .append("KDF algorithm: 0x").append(hex(u32(head, 0x2A8))).append("\n")
                    .append("KDF PRNG: 0x").append(hex(u32(head, 0x2AC))).append("\n")
                    .append("KDF iterations: ").append(u32(head, 0x2B0)).append("\n")
                    .append("KDF salt length: ").append(u32(head, 0x2B4)).append("\n")
                    .append("Blob IV size: ").append(u32(head, 0x2D8)).append("\n")
                    .append("Blob key bits: ").append(u32(head, 0x2FC)).append("\n")
                    .append("Blob algorithm: 0x").append(hex(u32(head, 0x300))).append("\n")
                    .append("Encrypted keyblob size: ").append(u32(head, 0x30C)).append("\n");
            } else {
                out.append("\nФайл короче полной старой структуры заголовка vfdecrypt v2.\n");
            }

            out.append("\nПримечание: это только диагностика структуры. Совпадение отдельных полей не доказывает, какая раскладка используется; расшифровка не выполняется.");
            return out.toString();
        }
    }

    private static long u32(byte[] b, int p) {
        return ((long)(b[p] & 255) << 24) | ((long)(b[p + 1] & 255) << 16) |
            ((long)(b[p + 2] & 255) << 8) | (long)(b[p + 3] & 255);
    }

    private static long u64(byte[] b, int p) {
        long hi = u32(b, p);
        long lo = u32(b, p + 4);
        if ((hi & 0x80000000L) != 0) return -1;
        return (hi << 32) | lo;
    }

    private static String hex(long value) {
        return String.format(Locale.US, "%x", value);
    }

    private static String hex(byte[] b, int p, int n) {
        StringBuilder s = new StringBuilder(n * 2);
        for (int i = 0; i < n; i++) s.append(String.format(Locale.US, "%02x", b[p + i] & 255));
        return s.toString();
    }
}
