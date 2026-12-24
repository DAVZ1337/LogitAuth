package com.logit.auth;

import java.io.UnsupportedEncodingException;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

final class Account {
    String issuer = "", label = "", secret = "", algorithm = "SHA1", type = "totp";
    int digits = 6, period = 30;
    long counter = 0;
    String title() {
        if (!issuer.trim().isEmpty()) return issuer.trim();
        String t = label.contains(":") ? label.substring(0, label.indexOf(':')) : label;
        return t.trim().isEmpty() ? "Cuenta" : t.trim();
    }
}

final class Totp {
    static byte[] decodeSecret(String value) {
        String n = value.replace(" ", "").replace("-", "").replace("=", "").toUpperCase();
        if (n.isEmpty()) throw new IllegalArgumentException("La clave secreta está vacía.");
        String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        int buffer = 0, bits = 0;
        List<Byte> out = new ArrayList<>();
        for (char c : n.toCharArray()) {
            int v = alphabet.indexOf(c);
            if (v < 0) throw new IllegalArgumentException("La clave no es Base32 válida.");
            buffer = (buffer << 5) | v; bits += 5;
            if (bits >= 8) { bits -= 8; out.add((byte) ((buffer >> bits) & 0xff)); }
        }
        if (out.isEmpty()) throw new IllegalArgumentException("La clave secreta no es válida.");
        byte[] r = new byte[out.size()];
        for (int i = 0; i < r.length; i++) r[i] = out.get(i);
        return r;
    }

    static String code(Account a, long epochSeconds) throws Exception {
        if (a.digits < 6 || a.digits > 8)
            throw new IllegalArgumentException("Parámetros no compatibles.");
        long counter;
        if ("hotp".equals(a.type)) counter = a.counter;
        else {
            if (a.period < 15 || a.period > 120)
                throw new IllegalArgumentException("Parámetros no compatibles.");
            counter = epochSeconds / a.period;
        }
        byte[] data = ByteBuffer.allocate(8).putLong(counter).array();
        String algo = "Hmac" + a.algorithm.toUpperCase().replace("-", "");
        Mac mac = Mac.getInstance(algo);
        mac.init(new SecretKeySpec(decodeSecret(a.secret), algo));
        byte[] hash = mac.doFinal(data);
        int offset = hash[hash.length - 1] & 0x0f;
        int binary = ((hash[offset] & 0x7f) << 24) | ((hash[offset + 1] & 0xff) << 16)
                | ((hash[offset + 2] & 0xff) << 8) | (hash[offset + 3] & 0xff);
        int modulus = a.digits == 6 ? 1_000_000 : a.digits == 7 ? 10_000_000 : 100_000_000;
        return String.format("%0" + a.digits + "d", binary % modulus);
    }

    static Account parseOtpAuth(String text) throws Exception {
        URI uri = new URI(text.trim());
        if (!"otpauth".equals(uri.getScheme())
                || (!"totp".equals(uri.getHost()) && !"hotp".equals(uri.getHost())))
            throw new IllegalArgumentException("El QR no es un código compatible.");
        String label = decode(uri.getRawPath() == null ? "" : uri.getRawPath().replaceFirst("^/", ""));
        Map<String, String> p = new HashMap<>();
        if (uri.getRawQuery() != null) for (String pair : uri.getRawQuery().split("&")) {
            String[] kv = pair.split("=", 2);
            if (kv.length == 2) p.put(decode(kv[0]).toLowerCase(), decode(kv[1]));
        }
        Account a = new Account();
        a.secret = p.get("secret");
        if (a.secret == null) throw new IllegalArgumentException("El QR no contiene una clave secreta.");
        a.issuer = p.containsKey("issuer") ? p.get("issuer")
                : (label.contains(":") ? label.substring(0, label.indexOf(':')) : "");
        a.algorithm = (p.containsKey("algorithm") ? p.get("algorithm") : "SHA1").toUpperCase().replace("-", "");
        if (!a.algorithm.equals("SHA1") && !a.algorithm.equals("SHA256") && !a.algorithm.equals("SHA512"))
            throw new IllegalArgumentException("Algoritmo no compatible.");
        a.type = uri.getHost();
        a.digits = Integer.parseInt(p.containsKey("digits") ? p.get("digits") : "6");
        a.period = Integer.parseInt(p.containsKey("period") ? p.get("period") : "30");
        a.counter = Long.parseLong(p.containsKey("counter") ? p.get("counter") : "0");
        a.label = (label.contains(":") ? label.substring(label.indexOf(':') + 1) : label).trim();
        decodeSecret(a.secret);
        if (a.digits < 6 || a.digits > 8 || a.counter < 0
                || ("totp".equals(a.type) && (a.period < 15 || a.period > 120)))
            throw new IllegalArgumentException("Parámetros no compatibles.");
        return a;
    }

    private static String decode(String s) throws UnsupportedEncodingException {
        return URLDecoder.decode(s, "UTF-8");
    }
}
