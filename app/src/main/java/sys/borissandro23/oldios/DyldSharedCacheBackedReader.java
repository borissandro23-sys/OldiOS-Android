package sys.borissandro23.oldios;

import java.io.File;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Read-only virtual-address reader for the legacy iOS 6 ARMv7 dyld shared cache.
 * Images remain backed by the original cache file; no standalone dylib is emitted.
 * This is a mapping primitive and structural probe, not a dyld implementation.
 */
public final class DyldSharedCacheBackedReader implements AutoCloseable {
    private static final long HEADER_SIZE = 112L;
    private static final long MAPPING_ENTRY_SIZE = 32L;
    private static final long IMAGE_ENTRY_SIZE = 32L;
    private static final long MH_MAGIC = 0xfeedfaceL;
    private static final long MH_DYLIB = 6L;

    private static final class Mapping {
        final long address, size, fileOffset;
        Mapping(long address, long size, long fileOffset) {
            this.address = address; this.size = size; this.fileOffset = fileOffset;
        }
    }

    private static final class Image {
        final long address;
        final String path;
        Image(long address, String path) { this.address = address; this.path = path; }
    }

    private final RandomAccessFile file;
    private final long fileLength;
    private final List<Mapping> mappings = new ArrayList<>();
    private final List<Image> images = new ArrayList<>();

    public DyldSharedCacheBackedReader(File cache) throws IOException {
        if (cache == null || !cache.isFile()) throw new IOException("Shared Cache не найден.");
        file = new RandomAccessFile(cache, "r");
        fileLength = file.length();
        try {
            if (fileLength < HEADER_SIZE) throw new IOException("Shared Cache header обрезан.");
            String magic = ascii(0L, 16);
            if (!magic.startsWith("dyld_v1") || !magic.contains("armv7"))
                throw new IOException("Ожидался legacy dyld_v1 armv7: " + magic);
            long mapOff = u32(16L), mapCount = u32(20L);
            long imageOff = u32(24L), imageCount = u32(28L);
            checkTable(mapOff, mapCount, MAPPING_ENTRY_SIZE, 64L, "mappings");
            checkTable(imageOff, imageCount, IMAGE_ENTRY_SIZE, 10000L, "images");

            for (long i = 0; i < mapCount; i++) {
                long p = mapOff + i * MAPPING_ENTRY_SIZE;
                long address = u64(p), size = u64(p + 8L), offset = u64(p + 16L);
                if (size == 0L || !range(offset, size, fileLength) ||
                    address > Long.MAX_VALUE - size)
                    throw new IOException("Некорректный mapping #" + i);
                mappings.add(new Mapping(address, size, offset));
            }
            for (long i = 0; i < imageCount; i++) {
                long p = imageOff + i * IMAGE_ENTRY_SIZE;
                long address = u64(p), pathOffset = u32(p + 24L);
                if (pathOffset >= fileLength) throw new IOException("Image path вне файла.");
                images.add(new Image(address, cString(pathOffset, 4096)));
            }
        } catch (IOException | RuntimeException e) {
            try { file.close(); } catch (IOException ignored) {}
            throw e;
        }
    }

    /** Reads bytes by guest virtual address, spanning adjacent cache mappings if needed. */
    public synchronized byte[] readVirtual(long address, int length) throws IOException {
        if (address < 0L || length < 0 || address > Long.MAX_VALUE - length)
            throw new IOException("Некорректный виртуальный диапазон.");
        byte[] output = new byte[length];
        long cursor = address;
        int written = 0;
        while (written < length) {
            Mapping found = null;
            for (Mapping m : mappings) {
                if (cursor >= m.address && cursor < m.address + m.size) { found = m; break; }
            }
            if (found == null) throw new IOException("Virtual address не покрыт Shared Cache mapping: 0x" + Long.toHexString(cursor));
            long available = found.address + found.size - cursor;
            int amount = (int)Math.min((long)(length - written), available);
            long offset = found.fileOffset + (cursor - found.address);
            if (!range(offset, amount, fileLength)) throw new IOException("Backing range выходит за Shared Cache.");
            file.seek(offset);
            file.readFully(output, written, amount);
            written += amount;
            cursor += amount;
        }
        return output;
    }

    public synchronized String inspectImage(String requestedPath) throws IOException {
        if (requestedPath == null || !requestedPath.startsWith("/"))
            throw new IOException("Нужен абсолютный install name образа.");
        Image selected = null;
        for (Image image : images) {
            if (requestedPath.equals(image.path)) {
                if (selected != null) throw new IOException("Повторная запись image path.");
                selected = image;
            }
        }
        StringBuilder out = new StringBuilder("SHARED CACHE BACKED IMAGE\n");
        out.append("Image: ").append(requestedPath).append('\n');
        out.append("Mappings: ").append(mappings.size()).append("; images: ").append(images.size()).append('\n');
        if (selected == null) return out.append("Статус: NOT_FOUND\n").toString();
        byte[] header = readVirtual(selected.address, 28);
        long magic = u32(header, 0), cpu = u32(header, 4), fileType = u32(header, 12);
        long ncmds = u32(header, 16), sizeofcmds = u32(header, 20);
        if (magic != MH_MAGIC) throw new IOException("По imageLoadAddress нет 32-bit little-endian Mach-O.");
        if (cpu != 12L) throw new IOException("Образ не ARM Mach-O.");
        if (ncmds > 8192L || sizeofcmds > 16L * 1024L * 1024L)
            throw new IOException("Load-command area превышает лимит.");
        byte[] commands = readVirtual(selected.address + 28L, (int)sizeofcmds);
        long cursor = 0L;
        int segments = 0, dependencies = 0;
        for (long i = 0; i < ncmds; i++) {
            if (cursor > commands.length - 8L) throw new IOException("Обрезан load command #" + i);
            long cmd = u32(commands, (int)cursor), size = u32(commands, (int)cursor + 4);
            if (size < 8L || size > commands.length - cursor) throw new IOException("Некорректный cmdsize #" + i);
            if (cmd == 1L) segments++;
            if (cmd == 0x0cL || cmd == 0x80000018L || cmd == 0x8000001fL || cmd == 0x80000023L) dependencies++;
            cursor += size;
        }
        if (cursor != sizeofcmds) throw new IOException("Сумма cmdsize не совпала с sizeofcmds.");
        out.append("Статус: IMAGE_FOUND\n")
            .append("Load address: 0x").append(Long.toHexString(selected.address)).append('\n')
            .append("Тип: ").append(fileType == MH_DYLIB ? "MH_DYLIB" : "Mach-O " + fileType).append('\n')
            .append("Load commands: ").append(ncmds).append("; segments: ").append(segments)
            .append("; dependencies: ").append(dependencies).append('\n')
            .append("Backing: исходный dyld_shared_cache_armv7, виртуальные адреса читаются через mappings.\n")
            .append("Режим: read-only; rebases/binds не применялись; код не запускался.");
        return out.toString();
    }

    private void checkTable(long offset, long count, long stride, long max, String name) throws IOException {
        if (count == 0L || count > max || offset > fileLength || count > (fileLength - offset) / stride)
            throw new IOException("Некорректная таблица " + name + ".");
    }
    private static boolean range(long offset, long size, long total) {
        return offset >= 0L && size >= 0L && offset <= total && size <= total - offset;
    }
    private long u32(long p) throws IOException {
        file.seek(p);
        return (long)file.readUnsignedByte() | ((long)file.readUnsignedByte() << 8) |
            ((long)file.readUnsignedByte() << 16) | ((long)file.readUnsignedByte() << 24);
    }
    private long u64(long p) throws IOException {
        file.seek(p);
        long v = 0L;
        for (int i = 0; i < 8; i++) v |= ((long)file.readUnsignedByte()) << (8 * i);
        if (v < 0L) throw new IOException("64-bit значение вне поддерживаемого диапазона.");
        return v;
    }
    private String ascii(long p, int n) throws IOException {
        byte[] b = new byte[n]; file.seek(p); file.readFully(b);
        int end = 0; while (end < n && b[end] != 0) end++;
        return new String(b, 0, end, StandardCharsets.US_ASCII).trim();
    }
    private String cString(long p, int limit) throws IOException {
        StringBuilder s = new StringBuilder(); file.seek(p);
        for (int i = 0; i < limit; i++) { int c = file.read(); if (c <= 0) break; s.append((char)c); }
        return s.toString();
    }
    private static long u32(byte[] b, int p) {
        return ((long)b[p] & 255L) | (((long)b[p+1] & 255L) << 8) |
            (((long)b[p+2] & 255L) << 16) | (((long)b[p+3] & 255L) << 24);
    }
    @Override public synchronized void close() throws IOException { file.close(); }
}
