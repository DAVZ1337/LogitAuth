# LogitAuth

Aplicación Android de autenticación en dos pasos (2FA), local y privada. Sin cuentas, sin nube y sin permiso de internet: los secretos se quedan en el móvil, cifrados.

## Características

- Códigos TOTP de 6 dígitos que cambian cada 30 segundos, todos a la vez.
- Barrita superior que marca el tiempo restante, sin números.
- Añadir cuentas escaneando el código QR o pegando la clave secreta a mano.
- Tocar un código lo copia; pulsación larga elimina la cuenta.
- Apertura con contraseña, huella o cara; se bloquea al salir de la app.
- Secretos cifrados con AES-256-GCM y clave derivada de la contraseña (PBKDF2); desbloqueo biométrico protegido con Android Keystore.
- Pantalla protegida contra capturas.
- Exportar e importar la bóveda en formato Aegis Authenticator (cifrado con contraseña y sin cifrar).
- Muy ligera: unos 0,28 MB.

## Descargar

El APK está en [Releases](https://github.com/DAVZ1337/LogitAuth/releases). Requiere Android 10 o superior.

## Código

Java nativo sin frameworks pesados, TOTP según RFC 6238 y escaneo QR con ZXing (ver `vendor/NOTICE.txt`). El script `build-apk.sh` compila y firma el APK; la clave de firma no se incluye en el repositorio y la contraseña se pasa por la variable de entorno `LOGITAUTH_STOREPASS`.
