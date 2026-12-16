package sys.borissandro23.oldios;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Locale;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Read-only encrcdsa v2 payload decryptor for the iPhone4,1 firmware-key path.
 *
 * Firmware images can supply the 36-byte content key material directly
 * (AES-128 key followed by HMAC-SHA1 key). In that case the passphrase
 * PBKDF2 / 3DES keyblob wrapping path is bypassed.
 */
public final class DmgV2Decryptor {
    private static final byte[] MAGIC = "encrcdsa".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] UDIF_TRAILER = "koly".getBytes(StandardCharsets.US_ASCII);
    private static final int HEADER_MIN = 0x4C;

    private DmgV2Decryptor() {}

    public interface Progress {
        void onProgress(long processed, long total);
    }

    public static String decryptFirmware(File input, File output, String keyHex,
                                          Progress progress) throws Exception {
        if (input == null || !input.isFile()) {
            throw new GeneralSecurityException("Исходный DMG не найден.");
        }
        if (output == null || input.getCanonicalFile().equals(output.getCanonicalFile())) {
            throw new GeneralSecurityException("Файл результата должен отличаться от исходного DMG.");
        }

        byte[] material = decodeHex(keyHex);
        if (material.length != 36) {
            throw new GeneralSecurityException("Для этого firmware-пути требуется 36 байт: AES-128 + HMAC-SHA1.");
        }

        byte[] aesKey = new byte[16];
        byte[] hmacKey = new byte[20];
        System.arraycopy(material, 0, aesKey, 0, aesKey.length);
        System.arraycopy(material, aesKey.length, hmacKey, 0, hmacKey.length);

        long inputLength = input.length();
        long dataOffset;
        long dataSize;
        long blockSize;
        long blockCount;
        long encryptedLength;

        try (RandomAccessFile in = new RandomAccessFile(input, "r")) {
            if (inputLength < HEADER_MIN) {
                throw new GeneralSecurityException("Файл короче заголовка encrcdsa v2.");
            }
            byte[] header = new byte[HEADER_MIN];
            in.readFully(header);
            for (int i = 0; i < MAGIC.length; i++) {
                if (header[i] != MAGIC[i]) {
                    throw new GeneralSecurityException("Сигнатура encrcdsa не найдена.");
                }
            }

            long version = u32(header, 0x08);
            long ivSize = u32(header, 0x0C);
            long mode = u32(header, 0x10);
            long algorithm = u32(header, 0x14);
            long keyBits = u32(header, 0x18);
            long ivKeyAlgorithm = u32(header, 0x1C);
            long ivKeyBits = u32(header, 0x20);
            blockSize = u32(header, 0x34);
            dataSize = u64(header, 0x38);
            dataOffset = u64(header, 0x40);
            long keyCount = u32(header, 0x48);

            if (version != 2 || ivSize != 16 || mode != 5 ||
                algorithm != 0x80000001L || keyBits != 128 ||
                ivKeyAlgorithm != 0x5B || ivKeyBits != 160) {
                throw new GeneralSecurityException("Параметры заголовка не соответствуют поддерживаемому AES-128-CBC/HMAC-SHA1.");
            }
            if (blockSize < 16 || blockSize > 1024 * 1024 || blockSize % 16 != 0) {
                throw new GeneralSecurityException("Недопустимый размер блока DMG: " + blockSize);
            }
            if (keyCount == 0 || keyCount > 64 || HEADER_MIN + keyCount * 20L > inputLength) {
                throw new GeneralSecurityException("Недопустимая таблица ключей encrcdsa.");
            }

            // Validate every key-table range without interpreting unknown record types.
            for (int i = 0; i < (int) keyCount; i++) {
                in.seek(HEADER_MIN + i * 20L);
                byte[] entry = new byte[20];
                in.readFully(entry);
                long recordOffset = u64(entry, 4);
                long recordSize = u64(entry, 12);
                if (recordOffset < 0 || recordSize < 0 ||
                    recordOffset > inputLength || recordSize > inputLength - recordOffset) {
                    throw new GeneralSecurityException("Запись ключа " + i + " выходит за границы файла.");
                }
            }

            if (dataSize <= 0 || dataOffset < 0 || dataOffset > inputLength) {
                throw new GeneralSecurityException("Некорректный диапазон зашифрованных данных.");
            }
            blockCount = ((dataSize - 1) / blockSize) + 1;
            if (blockCount > Long.MAX_VALUE / blockSize) {
                throw new GeneralSecurityException("Переполнение размера зашифрованных данных.");
            }
            encryptedLength = blockCount * blockSize;
            if (encryptedLength > inputLength - dataOffset) {
                throw new GeneralSecurityException("Последний зашифрованный блок выходит за границы файла.");
            }

            // Stream the payload sequentially. The previous implementation performed
            // millions of tiny seeks and writes; 1 MiB buffers reduce filesystem overhead.
            try (BufferedInputStream payloadIn = new BufferedInputStream(new FileInputStream(input), 1024 * 1024);
                 BufferedOutputStream payloadOut = new BufferedOutputStream(new FileOutputStream(output, false), 1024 * 1024)) {
                skipFully(payloadIn, dataOffset);
                int blockBytes = (int) blockSize;
                byte[] encrypted = new byte[blockBytes];
                byte[] decrypted = new byte[blockBytes];
                byte[] counter = new byte[4];
                byte[] iv = new byte[16];
                Mac mac = Mac.getInstance("HmacSHA1");
                mac.init(new SecretKeySpec(hmacKey, "HmacSHA1"));
                Cipher aes = Cipher.getInstance("AES/CBC/NoPadding");
                SecretKeySpec aesSpec = new SecretKeySpec(aesKey, "AES");

                long processed = 0;
                for (long block = 0; block < blockCount; block++) {
                    readFully(payloadIn, encrypted);

                    counter[0] = (byte) (block >>> 24);
                    counter[1] = (byte) (block >>> 16);
                    counter[2] = (byte) (block >>> 8);
                    counter[3] = (byte) block;
                    byte[] digest = mac.doFinal(counter);
                    System.arraycopy(digest, 0, iv, 0, iv.length);

                    aes.init(Cipher.DECRYPT_MODE, aesSpec, new IvParameterSpec(iv));
                    aes.doFinal(encrypted, 0, encrypted.length, decrypted, 0);
                    // The final encrypted block is padded to blockSize, but dataLen
                    // describes the exact plaintext length. Do not write the padding.
                    int plainBytes = (int) Math.min(blockSize, dataSize - block * blockSize);
                    payloadOut.write(decrypted, 0, plainBytes);

                    processed += blockSize;
                    if (progress != null && (block % 256 == 255 || block + 1 == blockCount)) {
                        progress.onProgress(processed, encryptedLength);
                    }
                }
                payloadOut.flush();
            }
        } catch (Exception e) {
            if (output.exists()) output.delete();
            throw e;
        }

        // A decrypted firmware RootFS is expected to contain a UDIF trailer.
        if (!hasUdifTrailer(output)) {
            output.delete();
            throw new GeneralSecurityException(
                "Ключ не подтвердил результат: сигнатура UDIF 'koly' не найдена. Расшифрованный файл удалён.");
        }

        return "РАСШИФРОВКА ENCRCDSA V2\n" +
            "Файл: " + input.getName() + "\n" +
            "Размер исходного файла: " + inputLength + " байт\n" +
            "Формат: encrcdsa v2\n" +
            "Режим: AES-128-CBC, IV из HMAC-SHA1\n" +
            "Размер блока: " + blockSize + " байт\n" +
            "Блоков обработано: " + blockCount + "\n" +
            "Зашифрованных данных обработано: " + encryptedLength + " байт\n" +
            "Источник ключа: встроенный firmware keydata (36 байт)\n" +
            "PBKDF2/3DES keyblob: пропущены для прямого firmware keydata\n" +
            "Размер результата: " + output.length() + " байт\n" +
            "Проверка UDIF trailer (koly): OK\n" +
            "Результат: " + output.getAbsolutePath() + "\n" +
            "Проверка выполнена по сигнатуре контейнера; содержимое HFS+ ещё не проверено.";
    }

    private static void skipFully(InputStream in, long count) throws Exception {
        long remaining = count;
        while (remaining > 0) {
            long skipped = in.skip(remaining);
            if (skipped > 0) {
                remaining -= skipped;
            } else {
                if (in.read() < 0) throw new java.io.EOFException("Не удалось перейти к данным DMG.");
                remaining--;
            }
        }
    }

    private static void readFully(InputStream in, byte[] buffer) throws Exception {
        int offset = 0;
        while (offset < buffer.length) {
            int read = in.read(buffer, offset, buffer.length - offset);
            if (read < 0) throw new java.io.EOFException("Зашифрованные данные DMG неожиданно закончились.");
            offset += read;
        }
    }

    private static boolean hasUdifTrailer(File file) throws Exception {
        if (file.length() < 512) return false;
        try (RandomAccessFile in = new RandomAccessFile(file, "r")) {
            in.seek(file.length() - 512);
            byte[] magic = new byte[4];
            in.readFully(magic);
            for (int i = 0; i < UDIF_TRAILER.length; i++) {
                if (magic[i] != UDIF_TRAILER[i]) return false;
            }
            return true;
        }
    }

    private static long u32(byte[] b, int p) {
        return ((long) (b[p] & 255) << 24) | ((long) (b[p + 1] & 255) << 16) |
            ((long) (b[p + 2] & 255) << 8) | (long) (b[p + 3] & 255);
    }

    private static long u64(byte[] b, int p) {
        long hi = u32(b, p);
        long lo = u32(b, p + 4);
        if ((hi & 0x80000000L) != 0) return -1;
        return (hi << 32) | lo;
    }

    private static byte[] decodeHex(String value) {
        if (value == null || (value.length() & 1) != 0) {
            throw new IllegalArgumentException("Некорректный hex ключ.");
        }
        byte[] result = new byte[value.length() / 2];
        for (int i = 0; i < result.length; i++) {
            int hi = Character.digit(value.charAt(i * 2), 16);
            int lo = Character.digit(value.charAt(i * 2 + 1), 16);
            if (hi < 0 || lo < 0) throw new IllegalArgumentException("Ключ содержит не-hex символ.");
            result[i] = (byte) ((hi << 4) | lo);
        }
        return result;
    }
}
