package sys.borissandro23.oldios;

import java.io.File;
import java.io.RandomAccessFile;
import java.security.GeneralSecurityException;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Read-only VFDecrypt-compatible decoder for legacy encrypted iOS rootfs DMGs.
 * The caller supplies the 40-byte VFDecrypt material: AES-128 key (16 bytes)
 * followed by HMAC-SHA1 key (20 bytes).
 */
public final class DmgDecryptor {
    private static final int CHUNK_SIZE = 4096;
    private static final int V1_FOOTER_SIZE = 0x4FC;
    private static final byte[] FOOTER_MAGIC = new byte[] {
        'c','d','s','a','e','n','c','r'
    };

    private DmgDecryptor() {}

    public interface Progress {
        void onProgress(long processed, long total);
    }

    public static void decryptV1(File input, File output, String keyHex,
                                 Progress progress) throws Exception {
        byte[] material = decodeHex(keyHex);
        if (material.length != 36) {
            throw new GeneralSecurityException("VFDecrypt key must contain 36 bytes (72 hex characters).");
        }
        byte[] aesKey = new byte[16];
        byte[] hmacKey = new byte[20];
        System.arraycopy(material, 0, aesKey, 0, aesKey.length);
        System.arraycopy(material, 16, hmacKey, 0, hmacKey.length);

        long inputLength = input.length();
        // This decoder implements legacy v1 images only. Version 2 uses an
        // "encrcdsa" header at offset zero and a different key-record layout.
        try (RandomAccessFile probe = new RandomAccessFile(input, "r")) {
            byte[] magic = new byte[8];
            if (inputLength >= magic.length) {
                probe.readFully(magic);
                if (new String(magic, java.nio.charset.StandardCharsets.US_ASCII).equals("encrcdsa")) {
                    throw new GeneralSecurityException(
                        "Обнаружен зашифрованный DMG формата v2 (encrcdsa). Текущий VFDecrypt-модуль поддерживает только v1.");
                }
            }
        }
        long inputLength = input.length();
        if (inputLength <= V1_FOOTER_SIZE) {
            throw new GeneralSecurityException("DMG is too small to contain a v1 encrypted image.");
        }
        long payloadLength = inputLength - V1_FOOTER_SIZE;
        // The reference vfdecrypt implementation reads only complete 4096-byte
        // chunks (fread(..., CHUNK_SIZE, 1, ...)); any final short tail is ignored.
        // Match that behavior rather than rejecting otherwise valid images.
        long decryptLength = payloadLength - (payloadLength % CHUNK_SIZE);
        if (decryptLength == 0) {
            throw new GeneralSecurityException("Encrypted DMG contains no complete 4096-byte data chunks.");
        }

        try (RandomAccessFile in = new RandomAccessFile(input, "r");
             RandomAccessFile out = new RandomAccessFile(output, "rw")) {
            byte[] footer = new byte[FOOTER_MAGIC.length];
            in.seek(inputLength - FOOTER_MAGIC.length);
            in.readFully(footer);
            for (int i = 0; i < FOOTER_MAGIC.length; i++) {
                if (footer[i] != FOOTER_MAGIC[i]) {
                    throw new GeneralSecurityException("Encrypted DMG footer marker cdsaencr was not found.");
                }
            }

            out.setLength(0);
            in.seek(0);
            byte[] encrypted = new byte[CHUNK_SIZE];
            byte[] counter = new byte[4];
            Mac mac = Mac.getInstance("HmacSHA1");
            mac.init(new SecretKeySpec(hmacKey, "HmacSHA1"));
            Cipher aes = Cipher.getInstance("AES/CBC/NoPadding");
            SecretKeySpec aesSpec = new SecretKeySpec(aesKey, "AES");

            long processed = 0;
            long chunkIndex = 0;
            while (processed < decryptLength) {
                in.readFully(encrypted);
                counter[0] = (byte) (chunkIndex >>> 24);
                counter[1] = (byte) (chunkIndex >>> 16);
                counter[2] = (byte) (chunkIndex >>> 8);
                counter[3] = (byte) chunkIndex;
                byte[] digest = mac.doFinal(counter);
                byte[] iv = new byte[16];
                System.arraycopy(digest, 0, iv, 0, iv.length);

                aes.init(Cipher.DECRYPT_MODE, aesSpec, new IvParameterSpec(iv));
                byte[] plain = aes.doFinal(encrypted);
                out.write(plain);

                processed += CHUNK_SIZE;
                chunkIndex++;
                if (progress != null && (chunkIndex % 256 == 0 || processed == decryptLength)) {
                    progress.onProgress(processed, decryptLength);
                }
            }
            out.getFD().sync();
        } catch (Exception e) {
            if (output.exists()) output.delete();
            throw e;
        }
    }

    private static byte[] decodeHex(String value) {
        if (value == null || (value.length() & 1) != 0) {
            throw new IllegalArgumentException("Invalid hexadecimal key.");
        }
        byte[] result = new byte[value.length() / 2];
        for (int i = 0; i < result.length; i++) {
            int hi = Character.digit(value.charAt(i * 2), 16);
            int lo = Character.digit(value.charAt(i * 2 + 1), 16);
            if (hi < 0 || lo < 0) throw new IllegalArgumentException("Key contains a non-hexadecimal character.");
            result[i] = (byte) ((hi << 4) | lo);
        }
        return result;
    }
}
