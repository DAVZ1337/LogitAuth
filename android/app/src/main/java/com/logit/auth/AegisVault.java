package com.logit.auth;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Exportación e importación de bóvedas en el formato de Aegis Authenticator
 * (versión 1 de bóveda, versión 3 de contenido), según la documentación
 * oficial del proyecto: contraseña con scrypt (N=2^15, r=8, p=1) que cifra
 * una clave maestra aleatoria en un slot de tipo 1, y contenido cifrado con
 * AES-256-GCM. También se lee y escribe la variante sin cifrar del formato.
 */
final class AegisVault {
    static final class NeedPassword extends Exception { }

    static final class Result {
        final List<Account> accounts = new ArrayList<>();
        int skipped;
        boolean encrypted;
    }

    // ---------- Exportar ----------

    static String exportEncrypted(List<Account> accounts, char[] password) throws Exception {
        SecureRandom random = new SecureRandom();
        byte[] masterKey = new byte[32]; random.nextBytes(masterKey);
        byte[] salt = new byte[32]; random.nextBytes(salt);
        byte[] slotNonce = new byte[12]; random.nextBytes(slotNonce);
        byte[] dbNonce = new byte[12]; random.nextBytes(dbNonce);

        byte[] derived = scrypt(utf8(password), salt, 32768, 8, 1, 32);
        byte[] wrapped = aesGcm(Cipher.ENCRYPT_MODE, derived, slotNonce, masterKey);
        byte[] dbCipher = aesGcm(Cipher.ENCRYPT_MODE, masterKey, dbNonce,
                dbJson(accounts).getBytes(StandardCharsets.UTF_8));

        Map<String, Object> slot = new LinkedHashMap<>();
        slot.put("type", 1L);
        slot.put("uuid", UUID.randomUUID().toString());
        slot.put("key", hex(slice(wrapped, 0, 32)));
        slot.put("key_params", params(slotNonce, slice(wrapped, 32, wrapped.length)));
        slot.put("n", 32768L); slot.put("r", 8L); slot.put("p", 1L);
        slot.put("salt", hex(salt));

        Map<String, Object> header = new LinkedHashMap<>();
        List<Object> slots = new ArrayList<>(); slots.add(slot);
        header.put("slots", slots);
        header.put("params", params(dbNonce, slice(dbCipher, dbCipher.length - 16, dbCipher.length)));

        Map<String, Object> root = new LinkedHashMap<>();
        root.put("version", 1L);
        root.put("header", header);
        root.put("db", Base64.getEncoder().encodeToString(slice(dbCipher, 0, dbCipher.length - 16)));
        return Json.write(root);
    }

    static String exportPlain(List<Account> accounts) {
        Map<String, Object> header = new LinkedHashMap<>();
        header.put("slots", null);
        header.put("params", null);
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("version", 1L);
        root.put("header", header);
        root.put("db", dbObject(accounts));
        return Json.write(root);
    }

    private static Map<String, Object> params(byte[] nonce, byte[] tag) {
        Map<String, Object> p = new LinkedHashMap<>();
        p.put("nonce", hex(nonce));
        p.put("tag", hex(tag));
        return p;
    }

    private static String dbJson(List<Account> accounts) { return Json.write(dbObject(accounts)); }

    private static Map<String, Object> dbObject(List<Account> accounts) {
        List<Object> entries = new ArrayList<>();
        for (Account a : accounts) {
            Map<String, Object> info = new LinkedHashMap<>();
            info.put("secret", a.secret.replace(" ", "").toUpperCase());
            info.put("algo", a.algorithm.toUpperCase().replace("-", ""));
            info.put("digits", (long) a.digits);
            if ("hotp".equals(a.type)) info.put("counter", a.counter);
            else info.put("period", (long) a.period);

            Map<String, Object> e = new LinkedHashMap<>();
            e.put("type", a.type);
            e.put("uuid", UUID.randomUUID().toString());
            e.put("name", a.label);
            e.put("issuer", a.issuer);
            e.put("note", "");
            e.put("favorite", false);
            e.put("icon", null);
            e.put("icon_mime", null);
            e.put("icon_hash", null);
            e.put("info", info);
            e.put("groups", new ArrayList<>());
            entries.add(e);
        }
        Map<String, Object> db = new LinkedHashMap<>();
        db.put("version", 3L);
        db.put("entries", entries);
        db.put("groups", new ArrayList<>());
        return db;
    }

    // ---------- Importar ----------

    static boolean isEncrypted(String json) throws Exception {
        Object root = Json.parse(json);
        if (!(root instanceof Map)) throw new IllegalArgumentException("El archivo no es una bóveda Aegis válida.");
        return ((Map<?, ?>) root).get("db") instanceof String;
    }

    static Result importVault(String json, char[] password) throws Exception {
        Object parsed = Json.parse(json);
        if (!(parsed instanceof Map)) throw new IllegalArgumentException("El archivo no es una bóveda Aegis válida.");
        Map<?, ?> root = (Map<?, ?>) parsed;
        long version = num(root.get("version"), -1);
        if (version != 1) throw new IllegalArgumentException("Versión de bóveda Aegis no compatible.");

        Result result = new Result();
        Object db = root.get("db");
        Map<?, ?> content;
        if (db instanceof String) {
            result.encrypted = true;
            if (password == null) throw new NeedPassword();
            content = decryptDb(root, (String) db, password);
        } else if (db instanceof Map) {
            content = (Map<?, ?>) db;
        } else {
            throw new IllegalArgumentException("El archivo no es una bóveda Aegis válida.");
        }

        Object entriesObj = content.get("entries");
        if (!(entriesObj instanceof List)) throw new IllegalArgumentException("La bóveda no contiene cuentas.");
        for (Object item : (List<?>) entriesObj) {
            Account a = parseEntry(item);
            if (a == null) result.skipped++;
            else result.accounts.add(a);
        }
        return result;
    }

    private static Map<?, ?> decryptDb(Map<?, ?> root, String dbB64, char[] password) throws Exception {
        Object headerObj = root.get("header");
        if (!(headerObj instanceof Map)) throw new IllegalArgumentException("Bóveda Aegis sin cabecera.");
        Map<?, ?> header = (Map<?, ?>) headerObj;
        Object slotsObj = header.get("slots");
        Object paramsObj = header.get("params");
        if (!(slotsObj instanceof List) || !(paramsObj instanceof Map))
            throw new IllegalArgumentException("Bóveda Aegis sin slots de contraseña.");

        byte[] masterKey = null;
        for (Object slotObj : (List<?>) slotsObj) {
            if (!(slotObj instanceof Map)) continue;
            Map<?, ?> slot = (Map<?, ?>) slotObj;
            if (num(slot.get("type"), -1) != 1) continue; // solo slots de contraseña
            try {
                long n = num(slot.get("n"), 0), r = num(slot.get("r"), 0), p = num(slot.get("p"), 0);
                if (n < 2 || n > (1 << 20) || (n & (n - 1)) != 0 || r < 1 || r > 32 || p < 1 || p > 16)
                    continue;
                byte[] salt = unhex(str(slot.get("salt")));
                byte[] derived = scrypt(utf8(password), salt, (int) n, (int) r, (int) p, 32);
                Map<?, ?> kp = (Map<?, ?>) slot.get("key_params");
                byte[] wrapped = concat(unhex(str(slot.get("key"))), unhex(str(kp.get("tag"))));
                masterKey = aesGcm(Cipher.DECRYPT_MODE, derived, unhex(str(kp.get("nonce"))), wrapped);
                break;
            } catch (Exception ignored) {
                // Contraseña que no abre este slot: probar el siguiente.
            }
        }
        if (masterKey == null) throw new IllegalArgumentException("Contraseña de la bóveda incorrecta.");

        Map<?, ?> params = (Map<?, ?>) paramsObj;
        byte[] cipher = concat(Base64.getDecoder().decode(dbB64), unhex(str(params.get("tag"))));
        byte[] plain = aesGcm(Cipher.DECRYPT_MODE, masterKey, unhex(str(params.get("nonce"))), cipher);
        Object content = Json.parse(new String(plain, StandardCharsets.UTF_8));
        if (!(content instanceof Map)) throw new IllegalArgumentException("Contenido de la bóveda no válido.");
        return (Map<?, ?>) content;
    }

    private static Account parseEntry(Object item) {
        try {
            if (!(item instanceof Map)) return null;
            Map<?, ?> e = (Map<?, ?>) item;
            String type = str(e.get("type")).toLowerCase();
            if (!type.equals("totp") && !type.equals("hotp")) return null;
            if (!(e.get("info") instanceof Map)) return null;
            Map<?, ?> info = (Map<?, ?>) e.get("info");
            Account a = new Account();
            a.type = type;
            a.issuer = str(e.get("issuer")).trim();
            a.label = str(e.get("name")).trim();
            a.secret = str(info.get("secret")).replace(" ", "").toUpperCase();
            a.algorithm = str(info.get("algo")).toUpperCase().replace("-", "");
            if (a.algorithm.isEmpty()) a.algorithm = "SHA1";
            if (!a.algorithm.equals("SHA1") && !a.algorithm.equals("SHA256") && !a.algorithm.equals("SHA512"))
                return null;
            a.digits = (int) num(info.get("digits"), 6);
            a.period = (int) num(info.get("period"), 30);
            a.counter = num(info.get("counter"), 0);
            if (a.digits < 6 || a.digits > 8) return null;
            if (type.equals("totp") && (a.period < 15 || a.period > 120)) return null;
            if (a.counter < 0) return null;
            Totp.decodeSecret(a.secret);
            if (a.issuer.isEmpty() && a.label.isEmpty()) return null;
            return a;
        } catch (Exception ex) {
            return null;
        }
    }

    // ---------- Cripto ----------

    private static byte[] aesGcm(int mode, byte[] key, byte[] nonce, byte[] data) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(mode, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
        return c.doFinal(data);
    }

    /** scrypt (RFC 7914) con PBKDF2-HMAC-SHA256 y Salsa20/8. */
    static byte[] scrypt(byte[] password, byte[] salt, int n, int r, int p, int dkLen) throws Exception {
        byte[] b = pbkdf2(password, salt, p * 128 * r);
        int[] x = new int[16];
        int[] y = new int[32 * r];
        int[] v = new int[n * 32 * r];
        int[] block = new int[32 * r];
        for (int i = 0; i < p; i++) {
            for (int j = 0; j < block.length; j++)
                block[j] = le32(b, i * 128 * r + j * 4);
            roMix(block, v, x, y, n, r);
            for (int j = 0; j < block.length; j++)
                putLe32(b, i * 128 * r + j * 4, block[j]);
        }
        return pbkdf2(password, b, dkLen);
    }

    private static void roMix(int[] block, int[] v, int[] x, int[] y, int n, int r) {
        int size = 32 * r;
        for (int i = 0; i < n; i++) {
            System.arraycopy(block, 0, v, i * size, size);
            blockMix(block, x, y, r);
        }
        for (int i = 0; i < n; i++) {
            int j = block[size - 16] & (n - 1);
            for (int k = 0; k < size; k++) block[k] ^= v[j * size + k];
            blockMix(block, x, y, r);
        }
    }

    private static void blockMix(int[] block, int[] x, int[] y, int r) {
        System.arraycopy(block, (2 * r - 1) * 16, x, 0, 16);
        for (int i = 0; i < 2 * r; i++) {
            for (int j = 0; j < 16; j++) x[j] ^= block[i * 16 + j];
            salsa208(x);
            System.arraycopy(x, 0, y, i * 16, 16);
        }
        for (int i = 0; i < r; i++) {
            System.arraycopy(y, i * 32, block, i * 16, 16);
            System.arraycopy(y, i * 32 + 16, block, (r + i) * 16, 16);
        }
    }

    private static void salsa208(int[] x) {
        int[] orig = x.clone();
        for (int round = 0; round < 8; round += 2) {
            x[4] ^= rot(x[0] + x[12], 7);   x[8] ^= rot(x[4] + x[0], 9);
            x[12] ^= rot(x[8] + x[4], 13);  x[0] ^= rot(x[12] + x[8], 18);
            x[9] ^= rot(x[5] + x[1], 7);    x[13] ^= rot(x[9] + x[5], 9);
            x[1] ^= rot(x[13] + x[9], 13);  x[5] ^= rot(x[1] + x[13], 18);
            x[14] ^= rot(x[10] + x[6], 7);  x[2] ^= rot(x[14] + x[10], 9);
            x[6] ^= rot(x[2] + x[14], 13);  x[10] ^= rot(x[6] + x[2], 18);
            x[3] ^= rot(x[15] + x[11], 7);  x[7] ^= rot(x[3] + x[15], 9);
            x[11] ^= rot(x[7] + x[3], 13);  x[15] ^= rot(x[11] + x[7], 18);
            x[1] ^= rot(x[0] + x[3], 7);    x[2] ^= rot(x[1] + x[0], 9);
            x[3] ^= rot(x[2] + x[1], 13);   x[0] ^= rot(x[3] + x[2], 18);
            x[6] ^= rot(x[5] + x[4], 7);    x[7] ^= rot(x[6] + x[5], 9);
            x[4] ^= rot(x[7] + x[6], 13);   x[5] ^= rot(x[4] + x[7], 18);
            x[11] ^= rot(x[10] + x[9], 7);  x[8] ^= rot(x[11] + x[10], 9);
            x[9] ^= rot(x[8] + x[11], 13);  x[10] ^= rot(x[9] + x[8], 18);
            x[12] ^= rot(x[15] + x[14], 7); x[13] ^= rot(x[12] + x[15], 9);
            x[14] ^= rot(x[13] + x[12], 13); x[15] ^= rot(x[14] + x[13], 18);
        }
        for (int i = 0; i < 16; i++) x[i] += orig[i];
    }

    private static int rot(int v, int bits) { return (v << bits) | (v >>> (32 - bits)); }

    private static byte[] pbkdf2(byte[] password, byte[] salt, int dkLen) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(password, "HmacSHA256"));
        byte[] out = new byte[dkLen];
        int done = 0;
        for (int block = 1; done < dkLen; block++) {
            mac.update(salt);
            mac.update((byte) (block >>> 24)); mac.update((byte) (block >>> 16));
            mac.update((byte) (block >>> 8)); mac.update((byte) block);
            byte[] u = mac.doFinal();
            int take = Math.min(u.length, dkLen - done);
            System.arraycopy(u, 0, out, done, take);
            done += take;
        }
        return out;
    }

    // ---------- Utilidades ----------

    private static byte[] utf8(char[] password) {
        return new String(password).getBytes(StandardCharsets.UTF_8);
    }

    private static String str(Object o) { return o == null ? "" : o.toString(); }

    private static long num(Object o, long fallback) {
        if (o instanceof Number) return ((Number) o).longValue();
        try { return Long.parseLong(str(o)); } catch (Exception e) { return fallback; }
    }

    private static byte[] slice(byte[] b, int from, int to) {
        byte[] out = new byte[to - from];
        System.arraycopy(b, from, out, 0, out.length);
        return out;
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = new byte[a.length + b.length];
        System.arraycopy(a, 0, out, 0, a.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }

    private static String hex(byte[] b) {
        StringBuilder s = new StringBuilder(b.length * 2);
        for (byte v : b) s.append(String.format("%02x", v));
        return s.toString();
    }

    private static byte[] unhex(String s) {
        s = s.trim();
        if (s.length() % 2 != 0) throw new IllegalArgumentException("Hexadecimal no válido.");
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++)
            out[i] = (byte) Integer.parseInt(s.substring(i * 2, i * 2 + 2), 16);
        return out;
    }

    private static int le32(byte[] b, int off) {
        return (b[off] & 0xff) | ((b[off + 1] & 0xff) << 8)
                | ((b[off + 2] & 0xff) << 16) | ((b[off + 3] & 0xff) << 24);
    }

    private static void putLe32(byte[] b, int off, int v) {
        b[off] = (byte) v; b[off + 1] = (byte) (v >>> 8);
        b[off + 2] = (byte) (v >>> 16); b[off + 3] = (byte) (v >>> 24);
    }

    /** JSON mínimo (objetos, listas, textos, números, booleanos y null). */
    static final class Json {
        private final String s;
        private int pos;

        private Json(String s) { this.s = s; }

        static Object parse(String s) {
            Json j = new Json(s);
            Object v = j.value();
            j.ws();
            if (j.pos != j.s.length()) throw new IllegalArgumentException("JSON no válido.");
            return v;
        }

        private void ws() { while (pos < s.length() && s.charAt(pos) <= ' ') pos++; }

        private Object value() {
            ws();
            if (pos >= s.length()) throw new IllegalArgumentException("JSON incompleto.");
            char c = s.charAt(pos);
            if (c == '{') return object();
            if (c == '[') return array();
            if (c == '"') return string();
            if (s.startsWith("true", pos)) { pos += 4; return Boolean.TRUE; }
            if (s.startsWith("false", pos)) { pos += 5; return Boolean.FALSE; }
            if (s.startsWith("null", pos)) { pos += 4; return null; }
            return number();
        }

        private Map<String, Object> object() {
            Map<String, Object> map = new LinkedHashMap<>();
            pos++; ws();
            if (pos < s.length() && s.charAt(pos) == '}') { pos++; return map; }
            while (true) {
                ws();
                String key = string();
                ws();
                if (pos >= s.length() || s.charAt(pos) != ':')
                    throw new IllegalArgumentException("JSON no válido.");
                pos++;
                map.put(key, value());
                ws();
                if (pos < s.length() && s.charAt(pos) == ',') { pos++; continue; }
                if (pos < s.length() && s.charAt(pos) == '}') { pos++; return map; }
                throw new IllegalArgumentException("JSON no válido.");
            }
        }

        private List<Object> array() {
            List<Object> list = new ArrayList<>();
            pos++; ws();
            if (pos < s.length() && s.charAt(pos) == ']') { pos++; return list; }
            while (true) {
                list.add(value());
                ws();
                if (pos < s.length() && s.charAt(pos) == ',') { pos++; continue; }
                if (pos < s.length() && s.charAt(pos) == ']') { pos++; return list; }
                throw new IllegalArgumentException("JSON no válido.");
            }
        }

        private String string() {
            if (s.charAt(pos) != '"') throw new IllegalArgumentException("JSON no válido.");
            pos++;
            StringBuilder out = new StringBuilder();
            while (pos < s.length()) {
                char c = s.charAt(pos++);
                if (c == '"') return out.toString();
                if (c == '\\') {
                    if (pos >= s.length()) break;
                    char e = s.charAt(pos++);
                    switch (e) {
                        case '"': out.append('"'); break;
                        case '\\': out.append('\\'); break;
                        case '/': out.append('/'); break;
                        case 'b': out.append('\b'); break;
                        case 'f': out.append('\f'); break;
                        case 'n': out.append('\n'); break;
                        case 'r': out.append('\r'); break;
                        case 't': out.append('\t'); break;
                        case 'u':
                            int cp = Integer.parseInt(s.substring(pos, pos + 4), 16);
                            pos += 4;
                            if (Character.isHighSurrogate((char) cp)
                                    && s.startsWith("\\u", pos)) {
                                int lo = Integer.parseInt(s.substring(pos + 2, pos + 6), 16);
                                if (Character.isLowSurrogate((char) lo)) {
                                    pos += 6;
                                    out.appendCodePoint(Character.toCodePoint((char) cp, (char) lo));
                                    break;
                                }
                            }
                            out.append((char) cp);
                            break;
                        default: throw new IllegalArgumentException("JSON no válido.");
                    }
                } else out.append(c);
            }
            throw new IllegalArgumentException("JSON incompleto.");
        }

        private Number number() {
            int start = pos;
            while (pos < s.length() && "-+0123456789.eE".indexOf(s.charAt(pos)) >= 0) pos++;
            if (start == pos) throw new IllegalArgumentException("JSON no válido.");
            String n = s.substring(start, pos);
            try { return Long.parseLong(n); }
            catch (NumberFormatException e) { return Double.parseDouble(n); }
        }

        static String write(Object value) {
            StringBuilder out = new StringBuilder();
            writeValue(out, value, 0);
            return out.toString();
        }

        private static void writeValue(StringBuilder out, Object v, int depth) {
            if (v == null) { out.append("null"); return; }
            if (v instanceof String) { writeString(out, (String) v); return; }
            if (v instanceof Number || v instanceof Boolean) { out.append(v); return; }
            String pad = indent(depth + 1);
            String closePad = indent(depth);
            if (v instanceof Map) {
                Map<?, ?> map = (Map<?, ?>) v;
                if (map.isEmpty()) { out.append("{}"); return; }
                out.append("{\n");
                boolean first = true;
                for (Map.Entry<?, ?> e : map.entrySet()) {
                    if (!first) out.append(",\n");
                    first = false;
                    out.append(pad);
                    writeString(out, e.getKey().toString());
                    out.append(": ");
                    writeValue(out, e.getValue(), depth + 1);
                }
                out.append("\n").append(closePad).append("}");
                return;
            }
            if (v instanceof List) {
                List<?> list = (List<?>) v;
                if (list.isEmpty()) { out.append("[]"); return; }
                out.append("[\n");
                boolean first = true;
                for (Object item : list) {
                    if (!first) out.append(",\n");
                    first = false;
                    out.append(pad);
                    writeValue(out, item, depth + 1);
                }
                out.append("\n").append(closePad).append("]");
                return;
            }
            writeString(out, v.toString());
        }

        private static String indent(int depth) {
            StringBuilder b = new StringBuilder();
            for (int i = 0; i < depth; i++) b.append("    ");
            return b.toString();
        }

        private static void writeString(StringBuilder out, String s) {
            out.append('"');
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                switch (c) {
                    case '"': out.append("\\\""); break;
                    case '\\': out.append("\\\\"); break;
                    case '\b': out.append("\\b"); break;
                    case '\f': out.append("\\f"); break;
                    case '\n': out.append("\\n"); break;
                    case '\r': out.append("\\r"); break;
                    case '\t': out.append("\\t"); break;
                    default:
                        if (c < 0x20) out.append(String.format("\\u%04x", (int) c));
                        else out.append(c);
                }
            }
            out.append('"');
        }
    }
}
