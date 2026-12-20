package sys.borissandro23.oldios;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Extracts legacy 32-bit ARM Mach-O images from an iOS dyld shared cache.
 * Output is inspection material only; images are never executed.
 */
public final class DyldSharedCacheExtractor {
    private static final long MH_MAGIC = 0xfeedfaceL;
    private static final long LC_SEGMENT = 1L;
    private static final long LC_SYMTAB = 2L;
    private static final long LC_DYSYMTAB = 0x0bL;
    private static final long LC_DYLD_INFO = 0x22L;
    private static final long LC_DYLD_INFO_ONLY = 0x80000022L;
    private static final long MAX_IMAGES = 10000L;
    private static final long MAX_MAPPINGS = 64L;
    private static final long MAX_IMAGE_SIZE = 128L * 1024L * 1024L;

    public static final class Result {
        public final int extracted;
        public final int errors;
        Result(int extracted, int errors) {
            this.extracted = extracted;
            this.errors = errors;
        }
    }

    private static final class Mapping {
        long address, size, fileOffset;
    }
    private static final class Image {
        long address, pathOffset;
        String path;
    }
    private static final class Command {
        long type;
        byte[] bytes;
        Command(long type, byte[] bytes) { this.type = type; this.bytes = bytes; }
    }
    private static final class SegmentData {
        long offset;
        byte[] bytes;
        SegmentData(long offset, byte[] bytes) { this.offset = offset; this.bytes = bytes; }
    }

    private DyldSharedCacheExtractor() {}

    public static Result extract(File cache, File output, File manifest, File errors)
            throws Exception {
        if (cache == null || !cache.isFile()) throw new IOException("Cache file missing");
        if (!output.exists() && !output.mkdirs()) throw new IOException("Cannot create output directory");
        int ok = 0, failed = 0;
        JSONArray records = new JSONArray();
        StringBuilder errorLog = new StringBuilder();
        try (RandomAccessFile in = new RandomAccessFile(cache, "r")) {
            long length = in.length();
            if (length < 112 || !asciiAt(in, 0, 16).startsWith("dyld_v1") ||
                !asciiAt(in, 0, 16).contains("armv7")) {
                throw new IOException("Expected dyld_v1 armv7 shared cache");
            }
            long mapOff = u32(in, 16), mapCount = u32(in, 20);
            long imageOff = u32(in, 24), imageCount = u32(in, 28);
            checkRange(mapOff, mapCount, 32, MAX_MAPPINGS, length, "mapping table");
            checkRange(imageOff, imageCount, 32, MAX_IMAGES, length, "image table");
            List<Mapping> maps = new ArrayList<>();
            for (int i = 0; i < (int)mapCount; i++) {
                long p = mapOff + i * 32L;
                Mapping m = new Mapping();
                m.address = u64(in, p);
                m.size = u64(in, p + 8);
                m.fileOffset = u64(in, p + 16);
                if (m.address < 0 || m.size <= 0 || m.fileOffset < 0 ||
                    !range(m.fileOffset, m.size, length) || m.address > Long.MAX_VALUE - m.size)
                    throw new IOException("Invalid mapping #" + i);
                maps.add(m);
            }
            List<Image> images = new ArrayList<>();
            for (int i = 0; i < (int)imageCount; i++) {
                long p = imageOff + i * 32L;
                Image image = new Image();
                image.address = u64(in, p);
                image.pathOffset = u32(in, p + 24);
                if (image.address < 0 || image.pathOffset < 0 || image.pathOffset >= length)
                    throw new IOException("Invalid image table entry #" + i);
                image.path = cString(in, image.pathOffset, 4096);
                if (!safeGuestPath(image.path)) throw new IOException("Unsafe image path at #" + i);
                images.add(image);
            }
            for (int i = 0; i < images.size(); i++) {
                Image image = images.get(i);
                try {
                    byte[] binary = extractOne(in, length, maps, image.address);
                    File target = new File(output, image.path.substring(1));
                    String root = output.getCanonicalPath() + File.separator;
                    File parent = target.getParentFile();
                    if (parent == null || (!parent.exists() && !parent.mkdirs()) ||
                        !parent.getCanonicalPath().startsWith(root))
                        throw new IOException("Output path escaped destination");
                    File temp = new File(parent, target.getName() + ".part");
                    try (java.io.FileOutputStream out = new java.io.FileOutputStream(temp)) {
                        out.write(binary);
                        out.getFD().sync();
                    }
                    if (target.exists() && !target.delete()) {
                        temp.delete();
                        throw new IOException("Cannot replace existing output");
                    }
                    if (!temp.renameTo(target)) {
                        temp.delete();
                        throw new IOException("Cannot publish extracted image");
                    }
                    JSONObject row = new JSONObject();
                    row.put("index", i);
                    row.put("path", image.path);
                    row.put("address", "0x" + Long.toHexString(image.address));
                    row.put("size", binary.length);
                    row.put("sha256", sha256(binary));
                    records.put(row);
                    ok++;
                } catch (Exception e) {
                    failed++;
                    errorLog.append(i).append(" | ").append(image.path).append(" | ")
                        .append(e.getClass().getSimpleName()).append(": ")
                        .append(e.getMessage()).append('\n');
                }
            }
        }
        try (java.io.FileOutputStream out = new java.io.FileOutputStream(manifest)) {
            out.write(records.toString(2).getBytes(StandardCharsets.UTF_8));
        }
        try (java.io.FileOutputStream out = new java.io.FileOutputStream(errors)) {
            out.write(errorLog.toString().getBytes(StandardCharsets.UTF_8));
        }
        return new Result(ok, failed);
    }

    private static byte[] extractOne(RandomAccessFile in, long cacheLength,
                                     List<Mapping> maps, long address) throws Exception {
        long header = translate(address, 28, maps);
        if (header < 0 || !range(header, 28, cacheLength) || u32(in, header) != MH_MAGIC)
            throw new IOException("Not a 32-bit little-endian Mach-O header");
        long cpu = u32(in, header + 4), ncmds = u32(in, header + 16);
        long sizeofcmds = u32(in, header + 20);
        if (cpu != 12 || ncmds > 8192 || sizeofcmds > 16L * 1024L * 1024L ||
            !range(header + 28, sizeofcmds, cacheLength))
            throw new IOException("Invalid ARM Mach-O load-command area");
        byte[] mh = read(in, header, (int)(28 + sizeofcmds));
        List<Command> commands = new ArrayList<>();
        int cursor = 28;
        for (int i = 0; i < (int)ncmds; i++) {
            if (cursor > mh.length - 8) throw new IOException("Truncated load command");
            long type = u32(mh, cursor), size = u32(mh, cursor + 4);
            if (size < 8 || size > mh.length - cursor) throw new IOException("Invalid cmdsize");
            commands.add(new Command(type, Arrays.copyOfRange(mh, cursor, cursor + (int)size)));
            cursor += (int)size;
        }
        if (cursor != mh.length) throw new IOException("sizeofcmds mismatch");

        long position = align(mh.length, 0x1000);
        List<SegmentData> segmentData = new ArrayList<>();
        Command linkedit = null;
        for (Command command : commands) {
            if (command.type != LC_SEGMENT) continue;
            byte[] b = command.bytes;
            if (b.length < 56) throw new IOException("Short LC_SEGMENT");
            String name = fixedName(b, 8, 16);
            long vm = u32(b, 24), vmSize = u32(b, 28);
            long fileSize = u32(b, 36), sectionCount = u32(b, 48);
            if (sectionCount > 4096 || 56L + sectionCount * 68L > b.length ||
                fileSize > vmSize || fileSize > MAX_IMAGE_SIZE)
                throw new IOException("Invalid segment geometry: " + name);
            if ("__LINKEDIT".equals(name)) {
                if (linkedit != null) throw new IOException("Duplicate __LINKEDIT");
                linkedit = command;
                continue;
            }
            if (fileSize == 0) {
                put32(b, 32, 0); put32(b, 36, 0);
            } else {
                long fileOffset = translate(vm, fileSize, maps);
                if (fileOffset < 0 || !range(fileOffset, fileSize, cacheLength))
                    throw new IOException("Segment is outside cache mappings: " + name);
                byte[] data = read(in, fileOffset, (int)fileSize);
                long newFileOffset = position;
                put32(b, 32, newFileOffset);
                put32(b, 36, fileSize);
                segmentData.add(new SegmentData(newFileOffset, data));
                position = align(position + fileSize, 0x1000);
            }
            for (int s = 0; s < (int)sectionCount; s++) {
                int q = 56 + s * 68;
                long sectionAddress = u32(b, q + 32);
                long sectionSize = u32(b, q + 36);
                long flags = u32(b, q + 56);
                long kind = flags & 0xff;
                boolean zeroFill = kind == 1 || kind == 0x0c || kind == 0x12;
                long sectionOffset = 0;
                if (!zeroFill && fileSize != 0 && sectionSize != 0) {
                    if (sectionAddress < vm || sectionSize > vmSize ||
                        sectionAddress - vm > vmSize - sectionSize ||
                        sectionAddress - vm > fileSize ||
                        sectionSize > fileSize - (sectionAddress - vm))
                        throw new IOException("Section outside file-backed segment");
                    sectionOffset = u32(b, 32) + sectionAddress - vm;
                    if (sectionOffset > 0xffffffffL) throw new IOException("Section offset overflow");
                }
                put32(b, q + 40, sectionOffset);
                put32(b, q + 48, 0);
                put32(b, q + 52, 0);
            }
        }
        if (linkedit == null) throw new IOException("Missing __LINKEDIT segment");
        long linkeditVm = u32(linkedit.bytes, 24);
        ByteArrayBuilder linked = new ByteArrayBuilder();
        final long linkBase = position;
        for (Command command : commands) {
            byte[] b = command.bytes;
            if (command.type == LC_DYLD_INFO || command.type == LC_DYLD_INFO_ONLY) {
                if (b.length < 48) throw new IOException("Short LC_DYLD_INFO");
                for (int p = 8; p < 48; p += 8) {
                    long off = u32(b, p), size = u32(b, p + 4);
                    long replacement = size == 0 ? 0 : linkBase + linked.put(read(in, off, checkedInt(size, MAX_IMAGE_SIZE)));
                    put32(b, p, replacement);
                }
            } else if (command.type == 0x26 || command.type == 0x29 ||
                       command.type == 0x1e || command.type == 0x2b ||
                       command.type == 0x2e) {
                if (b.length < 16) throw new IOException("Short linkedit-data command");
                long off = u32(b, 8), size = u32(b, 12);
                put32(b, 8, size == 0 ? 0 : linkBase + linked.put(read(in, off, checkedInt(size, MAX_IMAGE_SIZE))));
            } else if (command.type == 0x1d) {
                if (b.length >= 16) { put32(b, 8, 0); put32(b, 12, 0); }
            } else if (command.type == LC_SYMTAB) {
                if (b.length < 24) throw new IOException("Short LC_SYMTAB");
                long symoff = u32(b, 8), nsyms = u32(b, 12);
                long stroff = u32(b, 16), strsize = u32(b, 20);
                if (nsyms > 2_000_000 || nsyms * 12 > MAX_IMAGE_SIZE ||
                    !range(symoff, nsyms * 12, cacheLength) || !range(stroff, strsize, cacheLength))
                    throw new IOException("Invalid symbol/string table range");
                byte[] symbols = read(in, symoff, (int)(nsyms * 12));
                byte[] strings = read(in, stroff, checkedInt(strsize, MAX_IMAGE_SIZE));
                long newSymbols = linkBase + linked.put(symbols);
                long newStrings = linkBase + linked.put(strings);
                put32(b, 8, newSymbols); put32(b, 16, newStrings);
            } else if (command.type == LC_DYSYMTAB) {
                if (b.length < 80) throw new IOException("Short LC_DYSYMTAB");
                long indirectOffset = u32(b, 56), indirectCount = u32(b, 60);
                if (indirectCount > 4_000_000 || indirectCount * 4 > MAX_IMAGE_SIZE)
                    throw new IOException("Indirect symbol table too large");
                if (indirectCount != 0) {
                    long newOffset = linkBase + linked.put(read(in, indirectOffset,
                        (int)(indirectCount * 4)));
                    put32(b, 56, newOffset);
                } else put32(b, 56, 0);
                for (int p = 64; p < 80; p += 4) put32(b, p, 0);
                for (int p = 32; p < 56; p += 4) put32(b, p, 0);
            }
        }
        byte[] linkBytes = linked.toByteArray();
        put32(linkedit.bytes, 32, linkBase);
        put32(linkedit.bytes, 36, linkBytes.length);
        long originalVmSize = u32(linkedit.bytes, 28);
        put32(linkedit.bytes, 28, Math.max(originalVmSize, align(linkBytes.length, 0x1000)));

        ByteArrayBuilder output = new ByteArrayBuilder();
        output.append(mh);
        output.padTo(position);
        for (SegmentData segment : segmentData) output.writeAt(segment.offset, segment.bytes);
        output.writeAt(linkBase, linkBytes);
        byte[] result = output.toByteArray();
        if (result.length > MAX_IMAGE_SIZE) throw new IOException("Extracted image exceeds size limit");
        return result;
    }

    private static final class ByteArrayBuilder {
        private byte[] data = new byte[0];
        void append(byte[] value) { writeAt(data.length, value); }
        long put(byte[] value) {
            long offset = data.length;
            append(value);
            while ((data.length & 3) != 0) append(new byte[]{0});
            return offset;
        }
        void padTo(long size) {
            if (size > Integer.MAX_VALUE) throw new IllegalArgumentException("Output too large");
            if (data.length < size) data = Arrays.copyOf(data, (int)size);
        }
        void writeAt(long offset, byte[] value) {
            if (offset < 0 || offset > Integer.MAX_VALUE - value.length)
                throw new IllegalArgumentException("Output offset overflow");
            int end = (int)offset + value.length;
            if (end > data.length) data = Arrays.copyOf(data, end);
            System.arraycopy(value, 0, data, (int)offset, value.length);
        }
        byte[] toByteArray() { return data; }
    }

    private static long translate(long address, long size, List<Mapping> maps) {
        for (Mapping m : maps) {
            if (address >= m.address && address - m.address <= m.size &&
                size <= m.size - (address - m.address)) return m.fileOffset + address - m.address;
        }
        return -1;
    }
    private static boolean safeGuestPath(String path) {
        if (path == null || !path.startsWith("/") || path.contains("\\") ||
            path.indexOf('\0') >= 0) return false;
        for (String part : path.split("/")) if ("..".equals(part)) return false;
        return true;
    }
    private static void checkRange(long off, long count, long size, long max,
                                   long total, String name) throws IOException {
        if (count <= 0 || count > max || off < 0 || off > total ||
            count > (total - off) / size) throw new IOException("Invalid " + name);
    }
    private static boolean range(long off, long size, long total) {
        return off >= 0 && size >= 0 && off <= total && size <= total - off;
    }
    private static int checkedInt(long value, long max) throws IOException {
        if (value < 0 || value > max || value > Integer.MAX_VALUE)
            throw new IOException("Length exceeds extraction limit");
        return (int)value;
    }
    private static long align(long value, long boundary) {
        if (value < 0 || value > Long.MAX_VALUE - boundary) throw new IllegalArgumentException("Alignment overflow");
        return (value + boundary - 1) / boundary * boundary;
    }
    private static byte[] read(RandomAccessFile in, long off, int size) throws IOException {
        if (off < 0 || size < 0 || off > in.length() || size > in.length() - off)
            throw new IOException("Read outside cache file");
        byte[] bytes = new byte[size];
        in.seek(off); in.readFully(bytes);
        return bytes;
    }
    private static long u32(RandomAccessFile in, long off) throws IOException {
        in.seek(off);
        return (long)in.readUnsignedByte() | ((long)in.readUnsignedByte() << 8) |
            ((long)in.readUnsignedByte() << 16) | ((long)in.readUnsignedByte() << 24);
    }
    private static long u64(RandomAccessFile in, long off) throws IOException {
        in.seek(off);
        long value = 0;
        for (int i = 0; i < 8; i++) value |= ((long)in.readUnsignedByte()) << (8 * i);
        return value;
    }
    private static long u32(byte[] b, int off) {
        return (b[off] & 255L) | ((b[off+1] & 255L) << 8) |
            ((b[off+2] & 255L) << 16) | ((b[off+3] & 255L) << 24);
    }
    private static void put32(byte[] b, int off, long value) {
        if (value < 0 || value > 0xffffffffL) throw new IllegalArgumentException("32-bit field overflow");
        b[off] = (byte)value; b[off+1] = (byte)(value >>> 8);
        b[off+2] = (byte)(value >>> 16); b[off+3] = (byte)(value >>> 24);
    }
    private static String asciiAt(RandomAccessFile in, long off, int size) throws IOException {
        byte[] b = read(in, off, size);
        int end = 0; while (end < b.length && b[end] != 0) end++;
        return new String(b, 0, end, StandardCharsets.US_ASCII).trim();
    }
    private static String cString(RandomAccessFile in, long off, int max) throws IOException {
        StringBuilder s = new StringBuilder();
        in.seek(off);
        for (int i = 0; i < max; i++) {
            int c = in.read();
            if (c < 0) throw new IOException("Unterminated image path");
            if (c == 0) return s.toString();
            s.append((char)c);
        }
        throw new IOException("Image path exceeds limit");
    }
    private static String fixedName(byte[] b, int off, int size) {
        int end = off;
        while (end < off + size && b[end] != 0) end++;
        return new String(b, off, end - off, StandardCharsets.US_ASCII);
    }
    private static String sha256(byte[] bytes) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
        StringBuilder out = new StringBuilder();
        for (byte b : digest) out.append(String.format(java.util.Locale.US, "%02x", b & 255));
        return out.toString();
    }
}
