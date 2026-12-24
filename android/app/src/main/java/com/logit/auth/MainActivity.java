package com.logit.auth;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.net.Uri;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.view.WindowManager;
import android.view.WindowInsets;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

public class MainActivity extends Activity {
    private static final int BG = Color.rgb(16, 17, 19);
    private static final int PANEL = Color.rgb(25, 27, 31);
    private static final int TEXT = Color.rgb(241, 242, 244);
    private static final int MUTED = Color.rgb(146, 151, 161);
    private static final int ACCENT = Color.rgb(53, 208, 186);
    private static final int REQ_SCAN = 7, REQ_CAMERA = 8, REQ_EXPORT = 9, REQ_IMPORT = 10;

    private Vault vault;
    private List<Account> accounts = new ArrayList<>();
    private LinearLayout listBox;
    private ProgressBar topBar;
    private final Handler handler = new Handler(Looper.getMainLooper());
    private boolean scanning = false;
    private boolean picking = false;
    private char[] pendingExportPassword;
    private boolean pendingExportPlain;
    private long lastWindow = -1;

    private final Runnable ticker = new Runnable() {
        public void run() {
            long nowMs = System.currentTimeMillis();
            long window = nowMs / 30_000;
            int progress = (int) ((nowMs % 30_000) * 1000 / 30_000);
            if (topBar != null) topBar.setProgress(progress);
            if (window != lastWindow) { lastWindow = window; refreshCodes(); }
            handler.postDelayed(this, 100);
        }
    };

    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        // targetSdk 35: Android dibuja tras las barras del sistema (edge-to-edge).
        // Se declara explícito y el contenido se separa con insets en base().
        getWindow().setDecorFitsSystemWindows(false);
        getWindow().setStatusBarColor(BG);
        getWindow().setNavigationBarColor(BG);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        vault = new Vault(this);
        if (!vault.exists()) showCreatePassword();
        else showLock();
    }

    @Override protected void onPause() {
        super.onPause();
        handler.removeCallbacks(ticker);
        if (!scanning && !picking && vault != null && vault.unlocked()) {
            vault.lock();
            accounts = new ArrayList<>();
        }
    }

    @Override protected void onResume() {
        super.onResume();
        scanning = false;
        if (vault != null && vault.exists() && !vault.unlocked()) showLock();
        else if (vault != null && vault.unlocked()) { showMain(); handler.post(ticker); }
    }

    // ---------- Pantallas ----------

    private int statusBarHeight() {
        int id = getResources().getIdentifier("status_bar_height", "dimen", "android");
        return id > 0 ? getResources().getDimensionPixelSize(id) : dp(24);
    }

    private LinearLayout base() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(BG);
        // La barra del móvil (hora/batería) queda visible arriba y el contenido
        // empieza debajo con margen claro. Suelo inicial con la altura real de
        // la barra, por si los insets llegan a cero o tarde en algún móvil.
        root.setPadding(0, statusBarHeight(), 0, 0);
        root.setOnApplyWindowInsetsListener((v, insets) -> {
            android.graphics.Insets bars = insets.getInsets(WindowInsets.Type.systemBars());
            v.setPadding(bars.left, Math.max(bars.top, statusBarHeight()),
                    bars.right, bars.bottom);
            return WindowInsets.CONSUMED;
        });
        return root;
    }

    private void show(LinearLayout root) {
        setContentView(root);
        root.requestApplyInsets();
    }

    // Pantalla centrada y bonita para crear/introducir contraseña.
    private LinearLayout centeredCard(LinearLayout root) {
        root.setGravity(Gravity.CENTER_VERTICAL);
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(PANEL); bg.setCornerRadius(dp(22));
        card.setBackground(bg);
        card.setPadding(dp(26), dp(30), dp(26), dp(26));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.leftMargin = dp(24); lp.rightMargin = dp(24);
        root.addView(card, lp);
        TextView title = text("LogitAuth", 30, TEXT, true);
        title.setGravity(Gravity.CENTER_HORIZONTAL);
        card.addView(title);
        return card;
    }

    private TextView text(String s, float size, int color, boolean bold) {
        TextView t = new TextView(this);
        t.setText(s); t.setTextSize(size); t.setTextColor(color);
        if (bold) t.setTypeface(Typeface.DEFAULT_BOLD);
        return t;
    }

    private EditText passwordField(String hint) {
        EditText e = new EditText(this);
        e.setHint(hint);
        e.setHintTextColor(MUTED);
        e.setTextColor(TEXT);
        e.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        e.setSingleLine(true);
        return e;
    }

    private Button accentButton(String label) {
        Button btn = new Button(this);
        btn.setText(label);
        btn.setTextColor(BG);
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(ACCENT); bg.setCornerRadius(dp(14));
        btn.setBackground(bg);
        btn.setAllCaps(false);
        return btn;
    }

    private void showCreatePassword() {
        LinearLayout root = base();
        LinearLayout card = centeredCard(root);
        TextView sub = text("Crea una contraseña para proteger tus códigos.", 14, MUTED, false);
        sub.setGravity(Gravity.CENTER_HORIZONTAL);
        card.addView(space(8)); card.addView(sub);
        EditText p1 = passwordField("Contraseña (mínimo 6 caracteres)");
        EditText p2 = passwordField("Repite la contraseña");
        card.addView(space(24)); card.addView(p1); card.addView(space(10)); card.addView(p2); card.addView(space(18));
        Button create = accentButton("Crear");
        create.setOnClickListener(v -> {
            String a = p1.getText().toString(), c = p2.getText().toString();
            if (a.length() < 6) { toast("La contraseña debe tener al menos 6 caracteres."); return; }
            if (!a.equals(c)) { toast("Las contraseñas no coinciden."); return; }
            try {
                vault.create(a.toCharArray());
                accounts = new ArrayList<>();
                showMain(); handler.post(ticker);
            } catch (Exception e) { toast("No se pudo crear la bóveda."); }
        });
        card.addView(create, new LinearLayout.LayoutParams(-1, dp(52)));
        show(root);
    }

    private void showLock() {
        LinearLayout root = base();
        LinearLayout card = centeredCard(root);
        TextView sub = text("Introduce tu contraseña o usa huella o cara.", 14, MUTED, false);
        sub.setGravity(Gravity.CENTER_HORIZONTAL);
        card.addView(space(8)); card.addView(sub);
        EditText pass = passwordField("Contraseña");
        card.addView(space(24)); card.addView(pass); card.addView(space(18));
        Button unlock = accentButton("Desbloquear");
        unlock.setOnClickListener(v -> {
            if (vault.unlockWithPassword(pass.getText().toString().toCharArray())) {
                loadAccounts(); showMain(); handler.post(ticker);
            } else toast("Contraseña incorrecta.");
        });
        card.addView(unlock, new LinearLayout.LayoutParams(-1, dp(52)));
        if (canBiometric() && vault.hasBiometricCopy()) {
            card.addView(space(12));
            Button bio = new Button(this);
            bio.setText("Usar huella o cara");
            bio.setTextColor(TEXT); bio.setAllCaps(false);
            bio.setBackgroundColor(PANEL);
            bio.setOnClickListener(v -> promptBiometric());
            card.addView(bio, new LinearLayout.LayoutParams(-1, dp(48)));
            handler.postDelayed(this::promptBiometric, 350);
        }
        show(root);
    }

    private void showMain() {
        // La vista con los insets es la raíz real: sin contenedor intermedio
        // que pueda quedarse los insets y dejar el encabezado bajo la hora.
        LinearLayout root = base();

        topBar = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        topBar.setMax(1000);
        topBar.setProgressDrawable(getDrawable(R.drawable.top_bar));
        topBar.setBackgroundColor(Color.rgb(52, 55, 61));
        root.addView(topBar, new LinearLayout.LayoutParams(-1, dp(4)));

        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(dp(22), dp(20), dp(22), dp(16));
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        LinearLayout titles = new LinearLayout(this);
        titles.setOrientation(LinearLayout.VERTICAL);
        titles.addView(text("LogitAuth", 25, TEXT, true));
        titles.addView(text("AUTENTICADOR", 10, MUTED, false));
        header.addView(titles, new LinearLayout.LayoutParams(0, -2, 1));
        Button scan = new Button(this);
        scan.setText("Escanear QR"); scan.setTextColor(ACCENT); scan.setAllCaps(false);
        scan.setBackgroundColor(Color.TRANSPARENT);
        scan.setOnClickListener(v -> startScan());
        header.addView(scan);
        Button add = new Button(this);
        add.setText("+"); add.setTextSize(22); add.setTextColor(TEXT);
        add.setBackgroundColor(Color.TRANSPARENT);
        add.setOnClickListener(v -> showManualDialog());
        header.addView(add);
        Button menu = new Button(this);
        menu.setText("\u22ee"); menu.setTextSize(20); menu.setTextColor(TEXT);
        menu.setBackgroundColor(Color.TRANSPARENT);
        menu.setOnClickListener(v -> showVaultMenu());
        header.addView(menu);
        content.addView(header);
        content.addView(space(18));
        content.addView(text("CUENTAS", 11, MUTED, false));
        content.addView(space(8));

        ScrollView scroll = new ScrollView(this);
        listBox = new LinearLayout(this);
        listBox.setOrientation(LinearLayout.VERTICAL);
        scroll.addView(listBox);
        content.addView(scroll, new LinearLayout.LayoutParams(-1, 0, 1));
        root.addView(content, new LinearLayout.LayoutParams(-1, 0, 1));
        show(root);
        lastWindow = -1;
        refreshCodes();
    }

    private void refreshCodes() {
        if (listBox == null || !vault.unlocked()) return;
        listBox.removeAllViews();
        if (accounts.isEmpty()) {
            TextView empty = text("Todavía no hay cuentas.\nEscanea un QR o añade una clave manualmente.", 14, MUTED, false);
            empty.setGravity(Gravity.CENTER);
            empty.setPadding(0, dp(60), 0, 0);
            listBox.addView(empty);
            return;
        }
        long now = System.currentTimeMillis() / 1000;
        for (int i = 0; i < accounts.size(); i++) {
            Account a = accounts.get(i);
            LinearLayout card = new LinearLayout(this);
            card.setOrientation(LinearLayout.VERTICAL);
            GradientDrawable bg = new GradientDrawable();
            bg.setColor(PANEL); bg.setCornerRadius(dp(16));
            card.setBackground(bg);
            card.setPadding(dp(18), dp(16), dp(18), dp(16));
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
            lp.bottomMargin = dp(10);
            card.setLayoutParams(lp);
            card.addView(text(a.title(), 15, TEXT, true));
            if (!a.label.isEmpty()) card.addView(text(a.label, 12, MUTED, false));
            String code;
            try { code = Totp.code(a, now); } catch (Exception e) { code = "------"; }
            TextView codeView = text(code.length() == 6
                    ? code.substring(0, 3) + " " + code.substring(3) : code, 32, TEXT, true);
            codeView.setLetterSpacing(0.08f);
            codeView.setPadding(0, dp(10), 0, 0);
            final String rawCode = code;
            codeView.setOnClickListener(v -> {
                ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
                cm.setPrimaryClip(ClipData.newPlainText("código", rawCode));
                toast("Código copiado.");
                if ("hotp".equals(a.type)) { a.counter++; saveAccounts(); refreshCodes(); }
            });
            card.addView(codeView);
            final int index = i;
            card.setOnLongClickListener(v -> {
                new AlertDialog.Builder(this)
                        .setTitle("Eliminar cuenta")
                        .setMessage("Se eliminará «" + a.title() + "».")
                        .setPositiveButton("Eliminar", (d, w) -> {
                            accounts.remove(index);
                            saveAccounts(); refreshCodes();
                        })
                        .setNegativeButton("Cancelar", null).show();
                return true;
            });
            listBox.addView(card);
        }
    }

    // ---------- Añadir cuentas ----------

    private void showManualDialog() {
        LinearLayout form = new LinearLayout(this);
        form.setOrientation(LinearLayout.VERTICAL);
        form.setPadding(dp(20), dp(8), dp(20), 0);
        EditText issuer = field("Servicio (ej. GitHub)");
        EditText label = field("Cuenta / usuario");
        EditText secret = field("Clave secreta");
        form.addView(issuer); form.addView(label); form.addView(secret);
        new AlertDialog.Builder(this)
                .setTitle("Añadir cuenta")
                .setView(form)
                .setPositiveButton("Añadir", (d, w) -> {
                    try {
                        Account a = new Account();
                        a.issuer = issuer.getText().toString().trim();
                        a.label = label.getText().toString().trim();
                        a.secret = secret.getText().toString().replace(" ", "").toUpperCase();
                        if (a.issuer.isEmpty()) throw new IllegalArgumentException("Escribe el nombre del servicio.");
                        Totp.decodeSecret(a.secret);
                        addAccount(a);
                    } catch (Exception e) { toast(e.getMessage()); }
                })
                .setNegativeButton("Cancelar", null).show();
    }

    private EditText field(String hint) {
        EditText e = new EditText(this);
        e.setHint(hint); e.setSingleLine(true);
        return e;
    }

    private void startScan() {
        if (checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.CAMERA}, REQ_CAMERA);
            return;
        }
        scanning = true;
        startActivityForResult(new Intent(this, ScanActivity.class), REQ_SCAN);
    }

    @Override public void onRequestPermissionsResult(int req, String[] perms, int[] res) {
        if (req == REQ_CAMERA && res.length > 0 && res[0] == PackageManager.PERMISSION_GRANTED) startScan();
        else if (req == REQ_CAMERA) toast("Sin permiso de cámara no se puede escanear.");
    }

    @Override protected void onActivityResult(int req, int result, Intent data) {
        super.onActivityResult(req, result, data);
        scanning = false;
        picking = false;
        if (req == REQ_EXPORT) {
            if (result == RESULT_OK && data != null && data.getData() != null)
                writeExport(data.getData());
            else pendingExportPassword = null;
            return;
        }
        if (req == REQ_IMPORT) {
            if (result == RESULT_OK && data != null && data.getData() != null)
                readImport(data.getData());
            return;
        }
        if (req == REQ_SCAN && result == RESULT_OK && data != null) {
            try { addAccount(Totp.parseOtpAuth(data.getStringExtra("qr"))); }
            catch (Exception e) { toast(e.getMessage() == null ? "QR no compatible." : e.getMessage()); }
        }
    }

    private void addAccount(Account a) {
        for (Account x : accounts)
            if (x.secret.equals(a.secret) && x.issuer.equals(a.issuer)) { toast("Esa cuenta ya está añadida."); return; }
        accounts.add(a);
        saveAccounts();
        refreshCodes();
        toast("Cuenta añadida.");
    }


    // ---------- Exportar / importar bóveda (formato Aegis) ----------

    private void showVaultMenu() {
        new AlertDialog.Builder(this)
                .setTitle("Bóveda")
                .setItems(new String[]{"Exportar bóveda (Aegis)", "Importar bóveda (Aegis)"},
                        (d, which) -> {
                            if (which == 0) showExportOptions();
                            else startImport();
                        })
                .show();
    }

    private void showExportOptions() {
        if (accounts.isEmpty()) { toast("No hay cuentas para exportar."); return; }
        new AlertDialog.Builder(this)
                .setTitle("Exportar bóveda")
                .setMessage("Formato compatible con Aegis Authenticator.")
                .setPositiveButton("Cifrada con contraseña", (d, w) -> showExportPassword())
                .setNeutralButton("Sin cifrar", (d, w) -> confirmPlainExport())
                .setNegativeButton("Cancelar", null)
                .show();
    }

    private void showExportPassword() {
        LinearLayout form = new LinearLayout(this);
        form.setOrientation(LinearLayout.VERTICAL);
        form.setPadding(dp(20), dp(8), dp(20), 0);
        EditText p1 = passwordField("Contraseña de la bóveda (mínimo 6 caracteres)");
        EditText p2 = passwordField("Repite la contraseña");
        form.addView(p1); form.addView(p2);
        new AlertDialog.Builder(this)
                .setTitle("Exportar cifrada")
                .setView(form)
                .setPositiveButton("Exportar", (d, w) -> {
                    String a = p1.getText().toString(), c = p2.getText().toString();
                    if (a.length() < 6) { toast("La contraseña debe tener al menos 6 caracteres."); return; }
                    if (!a.equals(c)) { toast("Las contraseñas no coinciden."); return; }
                    pendingExportPassword = a.toCharArray();
                    pendingExportPlain = false;
                    startExportPicker();
                })
                .setNegativeButton("Cancelar", null)
                .show();
    }

    private void confirmPlainExport() {
        new AlertDialog.Builder(this)
                .setTitle("Exportar sin cifrar")
                .setMessage("El archivo contendrá las claves secretas en texto claro. "
                        + "Cualquiera que lo obtenga podrá generar tus códigos.")
                .setPositiveButton("Exportar sin cifrar", (d, w) -> {
                    pendingExportPassword = null;
                    pendingExportPlain = true;
                    startExportPicker();
                })
                .setNegativeButton("Cancelar", null)
                .show();
    }

    private void startExportPicker() {
        picking = true;
        Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("application/json");
        intent.putExtra(Intent.EXTRA_TITLE, "aegis-vault.json");
        startActivityForResult(intent, REQ_EXPORT);
    }

    private void writeExport(Uri uri) {
        final char[] password = pendingExportPassword;
        final boolean plain = pendingExportPlain;
        pendingExportPassword = null;
        final List<Account> snapshot = new ArrayList<>(accounts);
        toast("Exportando…");
        new Thread(() -> {
            try {
                String json = plain ? AegisVault.exportPlain(snapshot)
                        : AegisVault.exportEncrypted(snapshot, password);
                try (OutputStream out = getContentResolver().openOutputStream(uri, "wt")) {
                    out.write(json.getBytes(StandardCharsets.UTF_8));
                }
                handler.post(() -> toast("Bóveda exportada."));
            } catch (Exception e) {
                handler.post(() -> toast("No se pudo exportar la bóveda."));
            }
        }).start();
    }

    private void startImport() {
        picking = true;
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("*/*");
        startActivityForResult(intent, REQ_IMPORT);
    }

    private void readImport(Uri uri) {
        toast("Leyendo bóveda…");
        new Thread(() -> {
            try {
                String json;
                try (InputStream in = getContentResolver().openInputStream(uri);
                     ByteArrayOutputStream buf = new ByteArrayOutputStream()) {
                    byte[] chunk = new byte[16384];
                    int n;
                    while ((n = in.read(chunk)) > 0) {
                        buf.write(chunk, 0, n);
                        if (buf.size() > 10 * 1024 * 1024)
                            throw new IllegalArgumentException("Archivo demasiado grande.");
                    }
                    json = new String(buf.toByteArray(), StandardCharsets.UTF_8);
                }
                if (AegisVault.isEncrypted(json))
                    handler.post(() -> showImportPassword(json));
                else
                    handler.post(() -> finishImport(json, null));
            } catch (Exception e) {
                handler.post(() -> toast("El archivo no es una bóveda Aegis válida."));
            }
        }).start();
    }

    private void showImportPassword(String json) {
        LinearLayout form = new LinearLayout(this);
        form.setOrientation(LinearLayout.VERTICAL);
        form.setPadding(dp(20), dp(8), dp(20), 0);
        EditText pass = passwordField("Contraseña de la bóveda");
        form.addView(pass);
        new AlertDialog.Builder(this)
                .setTitle("Importar bóveda")
                .setMessage("La bóveda está cifrada. Introduce su contraseña.")
                .setView(form)
                .setPositiveButton("Importar", (d, w) ->
                        finishImport(json, pass.getText().toString().toCharArray()))
                .setNegativeButton("Cancelar", null)
                .show();
    }

    private void finishImport(String json, char[] password) {
        toast("Importando…");
        new Thread(() -> {
            try {
                AegisVault.Result result = AegisVault.importVault(json, password);
                handler.post(() -> {
                    int added = 0;
                    for (Account a : result.accounts) {
                        boolean dup = false;
                        for (Account x : accounts)
                            if (x.secret.equals(a.secret) && x.issuer.equals(a.issuer)
                                    && x.label.equals(a.label) && x.type.equals(a.type)) dup = true;
                        if (!dup) { accounts.add(a); added++; }
                    }
                    saveAccounts();
                    refreshCodes();
                    String msg = added == 1 ? "1 cuenta importada."
                            : added + " cuentas importadas.";
                    if (result.skipped > 0)
                        msg += " " + result.skipped + " no compatibles omitidas.";
                    toast(msg);
                });
            } catch (Exception e) {
                String msg = e.getMessage() == null ? "No se pudo importar la bóveda." : e.getMessage();
                handler.post(() -> toast(msg));
            }
        }).start();
    }

    // ---------- Biometría ----------

    private boolean canBiometric() {
        BiometricManager bm = (BiometricManager) getSystemService(BIOMETRIC_SERVICE);
        return bm != null && bm.canAuthenticate(
                BiometricManager.Authenticators.BIOMETRIC_WEAK) == BiometricManager.BIOMETRIC_SUCCESS;
    }

    private void promptBiometric() {
        if (vault.unlocked()) return;
        BiometricPrompt prompt = new BiometricPrompt.Builder(this)
                .setTitle("LogitAuth")
                .setSubtitle("Desbloquea con huella o cara")
                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_WEAK)
                .setNegativeButton("Usar contraseña", getMainExecutor(), (d, w) -> { })
                .build();
        prompt.authenticate(new CancellationSignal(), getMainExecutor(),
                new BiometricPrompt.AuthenticationCallback() {
                    @Override public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult r) {
                        if (vault.unlockWithBiometricCopy()) {
                            loadAccounts(); showMain(); handler.post(ticker);
                        } else toast("Usa tu contraseña esta vez.");
                    }
                });
    }

    // ---------- Utilidades ----------

    private void loadAccounts() {
        try { accounts = vault.load(); } catch (Exception e) { accounts = new ArrayList<>(); }
    }

    private void saveAccounts() {
        try { vault.save(accounts); } catch (Exception e) { toast("No se pudieron guardar las cuentas."); }
    }

    private View space(int h) {
        View v = new View(this);
        v.setLayoutParams(new LinearLayout.LayoutParams(-1, dp(h)));
        return v;
    }

    private int dp(int v) { return Math.round(v * getResources().getDisplayMetrics().density); }
    private void toast(String s) { Toast.makeText(this, s, Toast.LENGTH_SHORT).show(); }
}
