package sys.borissandro23.oldios;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.zip.DataFormatException;
import java.util.zip.Inflater;

/**
 * Conservative decmpfs type-4 Resource Fork decoder.
 * It only publishes a recovered file after every chunk and the final Mach-O header pass.
 */
public final class DecmpfsType4Decoder {
    private static final int CHUNK_SIZE = 65536;
    private static final Target[] TARGETS = {
        new Target("launchd", 78351L, 149296L, 2),
        new Target("dyld", 99721L, 196064L, 7),
        new Target("SpringBoard", 1321931L, 2765344L, 2)
    };

    private DecmpfsType4Decoder() {}

    private static final class Target {
        final String name;
        final long forkSize;
        final long unpackedSize;
        final long expectedFileType;
        Target(String name, long forkSize, long unpackedSize, long expectedFileType) {
            this.name = name;
            this.forkSize = forkSize;
            this.unpackedSize = unpackedSize;
            this.expectedFileType = expectedFileType;
        }
    }

    private static final class Chunk {
        final int offset;
        final int length;
        Chunk(int offset, int length) { this.offset = offset; this.length = length; }
    }

    public static String inspectAndDecode(File forksDirectory, File recoveredDirectory,
                                          File reportsDirectory) throws Exception {
        if (forksDirectory == null || !forksDirectory.isDirectory())
            throw new IOException("Каталог ResourceForks не найден: " + forksDirectory);
        if (!recoveredDirectory.exists() && !recoveredDirectory.mkdirs())
            throw new IOException("Не удалось создать каталог Recovered.");
        if (!reportsDirectory.exists() && !reportsDirectory.mkdirs())
            throw new IOException("Не удалось создать каталог Reports.");

        StringBuilder report = new StringBuilder();
        report.append("DECMPFS TYPE-4 RESOURCE FORK AUDIT\n");
        report.append("Input: ").append(forksDirectory.getAbsolutePath()).append('\n');
        report.append("Recovered: ").append(recoveredDirectory.getAbsolutePath()).append("\n\n");

        for (Target target : TARGETS) {
            File source = new File(forksDirectory, target.name + ".resource");
            report.append("[").append(target.name).append("]\n");
            if (!source.isFile()) {
                report.append("Status: MISSING\n\n");
                continue;
            }
            byte[] fork = readBounded(source, 8 * 1024 * 1024);
            report.append("Fork size: ").append(fork.length).append(" bytes\n");
            if (fork.length != target.forkSize) {
                report.append("Status: SIZE_MISMATCH (expected ")
                    .append(target.forkSize).append(")\n\n");
                continue;
            }
            try {
                byte[] decoded = decodeFork(fork, target, report);
                report.append("Decoded header[64]: ").append(hexPrefix(decoded, 64)).append('\n');
                report.append("Header interpretation: ").append(describeHeader(decoded)).append('\n');
                String macho = inspectMachO(decoded, target);
                if (macho == null) {
                    report.append("Mach-O: INVALID_OR_UNSUPPORTED_HEADER\n");
                    report.append("Status: DECODED_BUT_NOT_PUBLISHED\n\n");
                    continue;
                }
                File output = new File(recoveredDirectory, target.name);
                File temp = new File(recoveredDirectory, target.name + ".tmp");
                writeAndVerify(temp, decoded);
                if (output.exists() && !output.delete()) {
                    temp.delete();
                    throw new IOException("Не удалось заменить " + output.getName());
                }
                if (!temp.renameTo(output)) {
                    temp.delete();
                    throw new IOException("Не удалось опубликовать " + output.getName());
                }
                report.append("Mach-O: ").append(macho).append('\n');
                report.append("SHA-256: ").append(sha256(decoded)).append('\n');
                report.append("Output: ").append(output.getAbsolutePath()).append('\n');
                report.append("Status: DECODED_AND_VERIFIED\n\n");
            } catch (Exception e) {
                report.append("Status: NOT_DECODED\n");
                report.append("Reason: ").append(e.getMessage()).append("\n\n");
            }
        }

        String result = report.toString();
        File reportFile = new File(reportsDirectory, "oldios-decmpfs-type4-report.txt");
        try (FileOutputStream out = new FileOutputStream(reportFile)) {
            out.write(result.getBytes(StandardCharsets.UTF_8));
            out.getFD().sync();
        }
        return result + "Report: " + reportFile.getAbsolutePath();
    }

    private static byte[] decodeFork(byte[] fork, Target target, StringBuilder report)
            throws Exception {
        if (fork.length < 16) throw new IOException("Resource Fork header is truncated.");
        long dataOffset = u32be(fork, 0);
        long mapOffset = u32be(fork, 4);
        long dataLength = u32be(fork, 8);
        long mapLength = u32be(fork, 12);
        if (dataOffset < 16 || dataLength < 4 || dataOffset > fork.length ||
            dataLength > fork.length - dataOffset || mapOffset > fork.length ||
            mapLength > fork.length - mapOffset || mapOffset + mapLength != fork.length) {
            throw new IOException("Resource Manager header bounds are invalid.");
        }
        report.append(String.format(Locale.US,
            "Resource header: dataOffset=%d mapOffset=%d dataLength=%d mapLength=%d\n",
            dataOffset, mapOffset, dataLength, mapLength));

        long itemLength = u32be(fork, (int) dataOffset);
        if (itemLength != dataLength - 4 || itemLength < 4 || itemLength > Integer.MAX_VALUE)
            throw new IOException("Resource data item length does not match data area.");
        int count = u32le(fork, (int) dataOffset + 4);
        int expectedCount = (int) ((target.unpackedSize + CHUNK_SIZE - 1) / CHUNK_SIZE);
        if (count != expectedCount || count <= 0 || count > 4096)
            throw new IOException("Unexpected chunk count: " + count + ", expected " + expectedCount);
        int tableStart = (int) dataOffset + 8;
        long tableEndLong = (long) tableStart + (long) count * 8L;
        if (tableEndLong > dataOffset + dataLength || tableEndLong > fork.length)
            throw new IOException("Chunk table exceeds Resource data area.");
        int tableEnd = (int) tableEndLong;
        List<Chunk> chunks = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            int p = tableStart + i * 8;
            long offset = u32le(fork, p);
            long length = u32le(fork, p + 4);
            if (offset > Integer.MAX_VALUE || length <= 0 || length > Integer.MAX_VALUE)
                throw new IOException("Invalid chunk entry " + i);
            chunks.add(new Chunk((int) offset, (int) length));
        }
        report.append("Chunk count: ").append(count).append(" (expected ").append(expectedCount).append(")\n");

        int[] bases = {tableEnd, (int) dataOffset + 4, (int) dataOffset};
        String lastFailure = "No valid chunk-offset base.";
        for (int base : bases) {
            try {
                ByteArrayOutputStream output = new ByteArrayOutputStream((int) target.unpackedSize);
                for (int i = 0; i < chunks.size(); i++) {
                    Chunk chunk = chunks.get(i);
                    long start = (long) base + chunk.offset;
                    if (start < tableEnd || start > dataOffset + dataLength ||
                        chunk.length > dataOffset + dataLength - start || start + chunk.length > fork.length)
                        throw new IOException("Chunk " + i + " range is outside payload area.");
                    int expected = (int) Math.min(CHUNK_SIZE,
                        target.unpackedSize - (long) i * CHUNK_SIZE);
                    byte[] part = inflateChunk(fork, (int) start, chunk.length, expected);
                    output.write(part);
                }
                byte[] result = output.toByteArray();
                if (result.length != target.unpackedSize)
                    throw new IOException("Uncompressed total length mismatch: " + result.length);
                report.append("Chunk table base: ").append(base).append('\n');
                report.append("Chunk validation: ").append(count).append("/").append(count).append(" OK\n");
                report.append("Uncompressed size: ").append(result.length).append(" bytes\n");
                return result;
            } catch (Exception e) {
                lastFailure = e.getMessage();
            }
        }
        throw new IOException("Chunk table could not be validated: " + lastFailure);
    }

    private static byte[] inflateChunk(byte[] source, int offset, int length, int expected)
            throws Exception {
        if (length <= 0 || expected < 0) throw new IOException("Empty chunk.");
        // decmpfs type-4 permits a raw chunk marked by a 0xF low nibble.
        if ((source[offset] & 0x0F) == 0x0F) {
            if (length - 1 != expected) throw new IOException("Raw chunk length mismatch.");
            byte[] raw = new byte[expected];
            System.arraycopy(source, offset + 1, raw, 0, expected);
            return raw;
        }
        Inflater inflater = new Inflater();
        try {
            inflater.setInput(source, offset, length);
            byte[] output = new byte[expected];
            int total = 0;
            while (!inflater.finished() && total < expected) {
                int n = inflater.inflate(output, total, expected - total);
                if (n == 0) {
                    if (inflater.needsDictionary() || inflater.needsInput()) break;
                    throw new IOException("Zlib inflater made no progress.");
                }
                total += n;
            }
            if (!inflater.finished() || total != expected || inflater.getRemaining() != 0)
                throw new IOException("Zlib chunk failed size/end-marker validation.");
            return output;
        } catch (DataFormatException e) {
            throw new IOException("Invalid zlib chunk: " + e.getMessage());
        } finally {
            inflater.end();
        }
    }

    private static String describeHeader(byte[] data) {
        if (data.length < 4) return "TRUNCATED";
        long magic = Integer.toUnsignedLong(u32le(data, 0));
        if (magic == 0xFEEDFACEL || magic == 0xCEFAEDFEL) {
            if (data.length < 28) return "32-bit Mach-O header truncated";
            return String.format(Locale.US,
                "Mach-O32 magic=0x%08X cputype=0x%08X subtype=0x%08X filetype=%d ncmds=%d sizeofcmds=%d",
                magic, u32le(data, 4), u32le(data, 8), u32le(data, 12),
                u32le(data, 16), u32le(data, 20));
        }
        if (magic == 0xBFBAFECA || magic == 0xBEBAFECA)
            return "FAT/universal Mach-O signature detected";
        return String.format(Locale.US, "Unknown magic=0x%08X", magic);
    }

    private static String inspectMachO(byte[] data, Target target) {
        if (data.length < 28) return null;
        long magic = Integer.toUnsignedLong(u32le(data, 0));
        long cpu = u32le(data, 4);
        long subtype = u32le(data, 8);
        long filetype = u32le(data, 12);
        if (magic != 0xFEEDFACEL && magic != 0xCEFAEDFEL) return null;
        if (cpu != 12L || filetype != target.expectedFileType) return null;
        String type = filetype == 7L ? "MH_DYLINKER" : "MH_EXECUTE";
        return String.format(Locale.US, "32-bit ARM %s, cpuSubtype=0x%08X", type, subtype);
    }

    private static String hexPrefix(byte[] data, int max) {
        StringBuilder out = new StringBuilder();
        int n = Math.min(data.length, max);
        for (int i = 0; i < n; i++) {
            if (i > 0) out.append(' ');
            out.append(String.format(Locale.US, "%02X", data[i] & 255));
        }
        return out.toString();
    }

    private static byte[] readBounded(File file, int max) throws IOException {
        if (file.length() > max) throw new IOException("Resource Fork exceeds size limit.");
        byte[] data = new byte[(int) file.length()];
        try (java.io.FileInputStream in = new java.io.FileInputStream(file)) {
            int offset = 0;
            while (offset < data.length) {
                int n = in.read(data, offset, data.length - offset);
                if (n < 0) throw new IOException("Unexpected EOF.");
                offset += n;
            }
        }
        return data;
    }

    private static void writeAndVerify(File file, byte[] data) throws Exception {
        try (FileOutputStream out = new FileOutputStream(file)) {
            out.write(data);
            out.getFD().sync();
        }
        if (!file.isFile() || file.length() != data.length)
            throw new IOException("Recovered file size verification failed.");
        if (!sha256(data).equals(sha256(readBounded(file, data.length))))
            throw new IOException("Recovered file SHA-256 verification failed.");
    }

    private static String sha256(byte[] data) throws Exception {
        byte[] hash = MessageDigest.getInstance("SHA-256").digest(data);
        StringBuilder result = new StringBuilder();
        for (byte b : hash) result.append(String.format(Locale.US, "%02x", b & 255));
        return result.toString();
    }

    private static long u32be(byte[] b, int p) {
        return ((long)(b[p] & 255) << 24) | ((long)(b[p+1] & 255) << 16) |
            ((long)(b[p+2] & 255) << 8) | (long)(b[p+3] & 255);
    }

    private static int u32le(byte[] b, int p) {
        return (b[p] & 255) | ((b[p+1] & 255) << 8) |
            ((b[p+2] & 255) << 16) | ((b[p+3] & 255) << 24);
    }
}
