package sys.borissandro23.oldios;

import java.io.File;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.util.Locale;

/** Read-only parser for encrcdsa v2 header and key-record metadata. */
public final class EncryptedDmgHeader {
    private EncryptedDmgHeader() {}

    public static String inspect(File file) throws Exception {
        try (RandomAccessFile in = new RandomAccessFile(file, "r")) {
            long length = in.length();
            if (length < 0x4C) throw new Exception("Файл короче минимального заголовка encrcdsa.");
            byte[] fixed = new byte[0x4C];
            in.readFully(fixed);
            if (!"encrcdsa".equals(new String(fixed, 0, 8, StandardCharsets.US_ASCII)))
                throw new Exception("Сигнатура encrcdsa не найдена.");

            long version = u32(fixed, 0x08);
            if (version != 2) throw new Exception("Неподдерживаемая версия encrcdsa: " + version);

            long dataSize = u64(fixed, 0x38);
            long dataOffset = u64(fixed, 0x40);
            long count = u32(fixed, 0x48);
            StringBuilder out = new StringBuilder();
            out.append("Файл: ").append(file.getName()).append("\n")
                .append("Размер файла: ").append(length).append(" байт\n")
                .append("Формат: encrcdsa v2\n")
                .append("Размер IV данных: ").append(u32(fixed, 0x0C)).append("\n")
                .append("Режим шифрования: ").append(u32(fixed, 0x10)).append("\n")
                .append("Алгоритм шифрования: 0x").append(hex(u32(fixed, 0x14))).append(" (AES при 0x80000001)\n")
                .append("Размер ключа данных: ").append(u32(fixed, 0x18)).append(" бит\n")
                .append("PRNG algorithm: 0x").append(hex(u32(fixed, 0x1C))).append("\n")
                .append("PRNG key size: ").append(u32(fixed, 0x20)).append("\n")
                .append("UUID: ").append(hex(fixed, 0x24, 16)).append("\n")
                .append("Размер блока: ").append(u32(fixed, 0x34)).append(" байт\n")
                .append("Размер данных: ").append(dataSize).append(" байт\n")
                .append("Смещение данных: 0x").append(hex(dataOffset)).append("\n")
                .append("Проверка диапазона данных: ")
                .append(dataOffset >= 0 && dataSize >= 0 && dataOffset <= length &&
                    dataSize <= length - dataOffset ? "в пределах файла" : "требует проверки").append("\n");

            if (count > 64 || 0x4C + count * 20L > length)
                throw new Exception("Таблица ключей имеет недопустимое число записей или выходит за границы файла.");
            out.append("\nТаблица ключей: ").append(count).append(" записей\n");
            for (int i = 0; i < count; i++) {
                long row = 0x4CL + i * 20L;
                in.seek(row);
                byte[] entry = new byte[20];
                in.readFully(entry);
                long type = u32(entry, 0);
                long offset = u64(entry, 4);
                long size = u64(entry, 12);
                boolean valid = offset >= 0 && size >= 0 && offset <= length && size <= length - offset;
                out.append("\nЗапись ").append(i).append(": тип=").append(type)
                    .append(", offset=0x").append(hex(offset))
                    .append(", size=").append(size)
                    .append(", диапазон=").append(valid ? "OK" : "вне файла").append("\n");
                if (!valid) continue;

                if (type == 1) {
                    if (size < 0x68) {
                        out.append("  Ошибка: запись короче фиксированной структуры passphrase record.\n");
                        continue;
                    }
                    in.seek(offset);
                    byte[] rec = new byte[0x68];
                    in.readFully(rec);
                    long saltLength = u32(rec, 0x0C);
                    long ivSize = u32(rec, 0x30);
                    long blobSize = u32(rec, 0x64);
                    boolean recordValid = saltLength <= 32 && ivSize <= 32 && ivSize >= 8 &&
                        blobSize <= size - 0x68;
                    out.append("  Тип записи: passphrase key record\n")
                        .append("  KDF algorithm: 0x").append(hex(u32(rec, 0x00))).append("\n")
                        .append("  KDF PRNG: 0x").append(hex(u32(rec, 0x04))).append("\n")
                        .append("  PBKDF2 iterations: ").append(u32(rec, 0x08)).append("\n")
                        .append("  Salt length: ").append(saltLength).append(" байт\n")
                        .append("  Blob IV size: ").append(ivSize).append(" байт\n")
                        .append("  Blob wrapping key bits: ").append(u32(rec, 0x54)).append("\n")
                        .append("  Blob wrapping algorithm: 0x").append(hex(u32(rec, 0x58))).append("\n")
                        .append("  Blob padding: ").append(u32(rec, 0x5C)).append("\n")
                        .append("  Blob mode: ").append(u32(rec, 0x60)).append("\n")
                        .append("  Encrypted keyblob size: ").append(blobSize).append(" байт\n")
                        .append("  Проверка записи: ").append(recordValid ? "OK" : "ошибка размеров").append("\n");
                } else if (type == 2) {
                    out.append("  Тип записи: public-key / recovery record\n");
                } else {
                    out.append("  Тип записи пока не классифицирован; содержимое не интерпретируется.\n");
                }
            }

            out.append("\nСоли, IV и содержимое keyblob не выводятся. Расшифровка не выполняется.");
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
