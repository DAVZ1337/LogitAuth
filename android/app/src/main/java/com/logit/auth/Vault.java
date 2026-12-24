package com.logit.auth;

import android.content.Context;
import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Bóveda local: las cuentas se guardan cifradas con AES-256-GCM.
 * La clave sale de la contraseña (PBKDF2-HMAC-SHA256, 200.000 iteraciones).
 * Para huella/cara se guarda una copia de la clave cifrada con una clave
 * de Android Keystore que solo se usa tras el desbloqueo biométrico.
 */
final class Vault {
    private static final String PREFS = "logitauth_vault";
    private static final String KS_ALIAS = "logitauth_biometric_wrap";
    private final SharedPreferences prefs;
    private SecretKey vaultKey;

    Vault(Context ctx) { prefs = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE); }

    boolean exists() { return prefs.contains("salt") && prefs.contains("data"); }
    boolean unlocked() { return vaultKey != null; }
    void lock() { vaultKey = null; }
    boolean hasBiometricCopy() { return prefs.contains("bio_key"); }

    void create(char[] password) throws Exception {
        byte[] salt = new byte[16];
        new SecureRandom().nextBytes(salt);
        vaultKey = derive(password, salt);
        prefs.edit().putString("salt", b64(salt)).apply();
        save(new ArrayList<>());
        storeBiometricCopy();
    }

    boolean unlockWithPassword(char[] password) {
        try {
            SecretKey key = derive(password, unb64(prefs.getString("salt", "")));
            decrypt(key, prefs.getString("data", "")); // verifica
            vaultKey = key;
            storeBiometricCopy();
            return true;
        } catch (Exception e) { return false; }
    }

    boolean unlockWithBiometricCopy() {
        try {
            byte[] raw = decrypt(keystoreKey(), prefs.getString("bio_key", ""));
            SecretKey key = new SecretKeySpec(raw, "AES");
            decrypt(key, prefs.getString("data", ""));
            vaultKey = key;
            return true;
        } catch (Exception e) { return false; }
    }

    List<Account> load() throws Exception {
        String json = new String(decrypt(vaultKey, prefs.getString("data", "[]")), StandardCharsets.UTF_8);
        JSONArray arr = new JSONArray(json);
        List<Account> out = new ArrayList<>();
        for (int i = 0; i < arr.length(); i++) {
            JSONObject o = arr.getJSONObject(i);
            Account a = new Account();
            a.issuer = o.optString("issuer"); a.label = o.optString("label");
            a.secret = o.optString("secret"); a.algorithm = o.optString("algorithm", "SHA1");
            a.digits = o.optInt("digits", 6); a.period = o.optInt("period", 30);
            a.type = o.optString("type", "totp"); a.counter = o.optLong("counter", 0);
            out.add(a);
        }
        return out;
    }

    void save(List<Account> accounts) throws Exception {
        JSONArray arr = new JSONArray();
        for (Account a : accounts) arr.put(new JSONObject()
                .put("issuer", a.issuer).put("label", a.label).put("secret", a.secret)
                .put("algorithm", a.algorithm).put("digits", a.digits).put("period", a.period)
                .put("type", a.type).put("counter", a.counter));
        String enc = encrypt(vaultKey, arr.toString().getBytes(StandardCharsets.UTF_8));
        if (!prefs.edit().putString("data", enc).commit())
            throw new IllegalStateException("No se pudieron guardar las cuentas.");
    }

    private void storeBiometricCopy() {
        try {
            String enc = encrypt(keystoreKey(), vaultKey.getEncoded());
            prefs.edit().putString("bio_key", enc).apply();
        } catch (Exception ignored) { }
    }

    private SecretKey keystoreKey() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if (ks.containsAlias(KS_ALIAS)) return (SecretKey) ks.getKey(KS_ALIAS, null);
        KeyGenerator gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        gen.init(new KeyGenParameterSpec.Builder(KS_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256).build());
        return gen.generateKey();
    }

    private static SecretKey derive(char[] password, byte[] salt) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(password, salt, 200_000, 256);
        byte[] raw = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
        return new SecretKeySpec(raw, "AES");
    }

    private static String encrypt(SecretKey key, byte[] plain) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, key);
        byte[] iv = c.getIV();
        byte[] ct = c.doFinal(plain);
        byte[] all = new byte[iv.length + ct.length];
        System.arraycopy(iv, 0, all, 0, iv.length);
        System.arraycopy(ct, 0, all, iv.length, ct.length);
        return iv.length + ":" + b64(all);
    }

    private static byte[] decrypt(SecretKey key, String stored) throws Exception {
        int sep = stored.indexOf(':');
        int ivLen = Integer.parseInt(stored.substring(0, sep));
        byte[] all = unb64(stored.substring(sep + 1));
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, all, 0, ivLen));
        return c.doFinal(all, ivLen, all.length - ivLen);
    }

    private static String b64(byte[] b) { return Base64.encodeToString(b, Base64.NO_WRAP); }
    private static byte[] unb64(String s) { return Base64.decode(s, Base64.NO_WRAP); }
}
