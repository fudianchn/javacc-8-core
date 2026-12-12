/*-
 * #%L
 * JSQLParser library
 * %%
 * Copyright (C) 2004 - 2019 JSQLParser
 * %%
 * Dual licensed under GNU LGPL 2.1 or Apache License 2.0
 * #L%
 */
package org.javacc.audit;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

final class LookaheadCache {
    private static final String FORMAT = "lookahead-facts-3";
    private static final int LIMIT = 64 * 1024 * 1024;
    private static final int TAG_AND_INT = 1 + Integer.BYTES;

    private LookaheadCache() {}

    static String key(String source, String engine) {
        return LookaheadAnalysis.sha(FORMAT + "\n" + engine + "\n" + source);
    }

    static LookaheadSnapshot read(Path directory, String key) {
        Path path = directory.resolve(key + ".facts");
        try {
            if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)
                    || Files.size(path) > LIMIT) {
                return null;
            }
            try (DataInputStream input = new DataInputStream(Files.newInputStream(path))) {
                if (!FORMAT.equals(input.readUTF()) || !key.equals(input.readUTF())) {
                    return null;
                }
                String checksum = input.readUTF();
                byte[] bytes = readBytes(input);
                if (!checksum.equals(LookaheadAnalysis.sha(bytes)) || input.read() != -1) {
                    return null;
                }
                try (DataInputStream data = new DataInputStream(new ByteArrayInputStream(bytes))) {
                    Object value = readValue(data, 0, new ArrayList<>());
                    return data.read() == -1 ? LookaheadSnapshot.fromCache(value) : null;
                }
            }
        } catch (IOException | RuntimeException error) {
            return null;
        }
    }

    static void write(Path directory, String key, LookaheadSnapshot snapshot) throws IOException {
        Files.createDirectories(directory);
        if (Files.isSymbolicLink(directory)) {
            throw new IOException("Symlink cache directory: " + directory);
        }
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (DataOutputStream data = new DataOutputStream(bytes)) {
            if (!writeValue(data, snapshot.cacheValue(), new HashMap<>())) {
                return;
            }
        }
        byte[] payload = bytes.toByteArray();
        Path temporary = Files.createTempFile(directory, "facts-", ".tmp");
        try {
            try (DataOutputStream data =
                    new DataOutputStream(Files.newOutputStream(temporary))) {
                data.writeUTF(FORMAT);
                data.writeUTF(key);
                data.writeUTF(LookaheadAnalysis.sha(payload));
                data.writeInt(payload.length);
                if (data.size() + payload.length > LIMIT) {
                    return;
                }
                data.write(payload);
            }
            try {
                Files.move(temporary, directory.resolve(key + ".facts"),
                        StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException unsupported) {
                Files.move(temporary, directory.resolve(key + ".facts"),
                        StandardCopyOption.REPLACE_EXISTING);
            }
        } finally {
            Files.deleteIfExists(temporary);
        }
    }

    private static int size(DataInputStream input) throws IOException {
        int size = input.readInt();
        if (size < 0 || size > LIMIT) {
            throw new IOException("Invalid cache size");
        }
        return size;
    }

    private static byte[] readBytes(DataInputStream input) throws IOException {
        int expected = size(input);
        byte[] bytes = new byte[expected];
        input.readFully(bytes);
        return bytes;
    }

    private static boolean writeValue(DataOutputStream output, Object value,
            Map<String, Integer> strings) throws IOException {
        if (output.size() > LIMIT - TAG_AND_INT) {
            return false;
        }
        if (value == null) {
            output.writeByte('n');
        } else if (value instanceof String) {
            return writeString(output, (String) value, strings);
        } else if (value instanceof Boolean) {
            output.writeByte('b');
            output.writeBoolean((Boolean) value);
        } else if (value instanceof Integer) {
            output.writeByte('i');
            output.writeInt((Integer) value);
        } else if (value instanceof Map<?, ?>) {
            output.writeByte('m');
            output.writeInt(((Map<?, ?>) value).size());
            for (Map.Entry<?, ?> entry : ((Map<?, ?>) value).entrySet()) {
                if (!writeValue(output, entry.getKey().toString(), strings)
                        || !writeValue(output, entry.getValue(), strings)) {
                    return false;
                }
            }
        } else if (value instanceof Collection<?>) {
            output.writeByte(value instanceof Set<?> ? 't' : 'l');
            output.writeInt(((Collection<?>) value).size());
            for (Object item : (Collection<?>) value) {
                if (!writeValue(output, item, strings)) {
                    return false;
                }
            }
        } else {
            throw new IOException("Unsupported cache value: " + value.getClass());
        }
        return true;
    }

    private static boolean writeString(DataOutputStream output, String value,
            Map<String, Integer> strings) throws IOException {
        Integer index = strings.get(value);
        if (index != null) {
            output.writeByte('r');
            output.writeInt(index);
            return true;
        }
        byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
        if (bytes.length > LIMIT - output.size() - TAG_AND_INT) {
            return false;
        }
        strings.put(value, strings.size());
        output.writeByte('s');
        output.writeInt(bytes.length);
        output.write(bytes);
        return true;
    }

    private static Object readValue(DataInputStream input, int depth, List<String> strings)
            throws IOException {
        if (depth > 64) {
            throw new IOException("Invalid cache nesting");
        }
        int tag = input.readUnsignedByte();
        switch (tag) {
            case 'n':
                return null;
            case 's':
                String value = new String(readBytes(input), StandardCharsets.UTF_8);
                strings.add(value);
                return value;
            case 'r':
                int index = size(input);
                if (index >= strings.size()) {
                    throw new IOException("Invalid cache string reference");
                }
                return strings.get(index);
            case 'b':
                return input.readBoolean();
            case 'i':
                return input.readInt();
            case 'm':
                return readMap(input, depth, strings);
            case 't':
            case 'l':
                return readCollection(input, depth, tag == 't', strings);
            default:
                throw new IOException("Unknown cache value");
        }
    }

    private static Map<String, Object> readMap(DataInputStream input, int depth, List<String> strings)
            throws IOException {
        Map<String, Object> result = new TreeMap<>();
        int size = size(input);
        for (int i = 0; i < size; i++) {
            Object key = readValue(input, depth + 1, strings);
            if (!(key instanceof String) || result.containsKey(key)) {
                throw new IOException("Invalid cache key");
            }
            result.put((String) key, readValue(input, depth + 1, strings));
        }
        return result;
    }

    private static Collection<Object> readCollection(DataInputStream input, int depth, boolean set,
            List<String> strings) throws IOException {
        Collection<Object> result = set ? new LinkedHashSet<>() : new ArrayList<>();
        int size = size(input);
        for (int i = 0; i < size; i++) {
            result.add(readValue(input, depth + 1, strings));
        }
        return result;
    }
}
