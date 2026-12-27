// Classic script shared only by Falsefloor's isolated-world overlays.
(() => {
  if (globalThis.__ffOverlayMessages) return;

  const languages = ['tr', 'de', 'fr', 'es', 'ru'];
  const messages = {
    'Dismiss': ['Kapat', 'Schließen', 'Fermer', 'Cerrar', 'Закрыть'],
    'Update': ['Güncelle', 'Ändern', 'Modifier', 'Actualizar', 'Обновить'],
    'Save': ['Kaydet', 'Speichern', 'Enregistrer', 'Guardar', 'Сохранить'],
    'Login': ['Giriş', 'Anmeldung', 'Connexion', 'Acceso', 'Вход'],
    'Update saved password?': ['Kayıtlı parola güncellensin mi?', 'Gespeichertes Passwort aktualisieren?', 'Mettre à jour le mot de passe enregistré ?', '¿Actualizar la contraseña guardada?', 'Обновить сохранённый пароль?'],
    'Save password in Falsefloor?': ['Parola Falsefloor’a kaydedilsin mi?', 'Passwort in Falsefloor speichern?', 'Enregistrer le mot de passe dans Falsefloor ?', '¿Guardar la contraseña en Falsefloor?', 'Сохранить пароль в Falsefloor?'],
    'Username / Email': ['Kullanıcı adı / E-posta', 'Benutzername / E-Mail', 'Identifiant / E-mail', 'Usuario / Correo', 'Имя пользователя / Почта'],
    'Optional username': ['Kullanıcı adı (isteğe bağlı)', 'Benutzername (optional)', 'Identifiant (facultatif)', 'Usuario (opcional)', 'Имя пользователя (необязательно)'],
    'Password': ['Parola', 'Passwort', 'Mot de passe', 'Contraseña', 'Пароль'],
    'Update password': ['Parolayı güncelle', 'Passwort aktualisieren', 'Actualiser le mot de passe', 'Actualizar contraseña', 'Обновить пароль'],
    'Save password': ['Parolayı kaydet', 'Passwort speichern', 'Enregistrer le mot de passe', 'Guardar contraseña', 'Сохранить пароль'],
    'Saving...': ['Kaydediliyor...', 'Speichern...', 'Enregistrement...', 'Guardando...', 'Сохранение...'],
    '✓ Updated': ['✓ Güncellendi', '✓ Aktualisiert', '✓ Mis à jour', '✓ Actualizada', '✓ Обновлено'],
    '✓ Saved': ['✓ Kaydedildi', '✓ Gespeichert', '✓ Enregistré', '✓ Guardada', '✓ Сохранено'],
    'Not now': ['Şimdi değil', 'Jetzt nicht', 'Plus tard', 'Ahora no', 'Не сейчас'],
    'Fill login': ['Bilgileri doldur', 'Zugangsdaten ausfüllen', 'Remplir les champs', 'Rellenar datos', 'Заполнить данные'],
    'Saved account': ['Kayıtlı hesap', 'Gespeichertes Konto', 'Compte enregistré', 'Cuenta guardada', 'Сохранённый аккаунт'],
    'Previous account': ['Önceki hesap', 'Vorheriges Konto', 'Compte précédent', 'Cuenta anterior', 'Предыдущий аккаунт'],
    'Next account': ['Sonraki hesap', 'Nächstes Konto', 'Compte suivant', 'Cuenta siguiente', 'Следующий аккаунт'],
    '✓ Filled': ['✓ Dolduruldu', '✓ Ausgefüllt', '✓ Rempli', '✓ Rellenado', '✓ Заполнено'],
    'Fill code': ['Kodu doldur', 'Code einfügen', 'Insérer le code', 'Insertar código', 'Вставить код'],
    'Copy': ['Kopyala', 'Kopieren', 'Copier', 'Copiar', 'Копировать'],
    'Not found': ['Bulunamadı', 'Nicht gefunden', 'Introuvable', 'No encontrado', 'Не найдено'],
    '✓ Copied': ['✓ Kopyalandı', '✓ Kopiert', '✓ Copié', '✓ Copiado', '✓ Скопировано'],
    'Failed': ['Başarısız', 'Fehler', 'Échec', 'Error', 'Ошибка'],
    'Drag the square over the QR code on screen': ['Kareyi ekrandaki QR kodun üzerine sürükleyin', 'Ziehe das Quadrat über den QR-Code auf dem Bildschirm', 'Faites glisser le carré sur le code QR à l’écran', 'Arrastra el cuadrado sobre el código QR de la pantalla', 'Перетащите квадрат на QR-код на экране'],
    'Esc • Close': ['Esc • Kapat', 'Esc • Schließen', 'Échap • Fermer', 'Esc • Cerrar', 'Esc • Закрыть'],
    'Resize square': ['Kareyi yeniden boyutlandır', 'Quadratgröße ändern', 'Redimensionner le carré', 'Ajustar el tamaño del cuadrado', 'Изменить размер квадрата'],
    'Scan QR': ['QR tara', 'QR scannen', 'Scanner le QR', 'Escanear QR', 'Сканировать QR'],
    'Cancel': ['İptal', 'Abbrechen', 'Annuler', 'Cancelar', 'Отмена'],
    'Scanning...': ['Taranıyor...', 'Scannen...', 'Analyse...', 'Escaneando...', 'Сканирование...'],
    'Vault is locked.': ['Kasa kilitli.', 'Tresor gesperrt.', 'Le coffre est verrouillé.', 'La bóveda está bloqueada.', 'Хранилище заблокировано.'],
    'Active tab not found.': ['Etkin sekme bulunamadı.', 'Aktiver Tab nicht gefunden.', 'Onglet actif introuvable.', 'No se encontró la pestaña activa.', 'Активная вкладка не найдена.'],
    'No QR code found inside the square.': ['Karenin içinde QR kod bulunamadı.', 'Kein QR-Code im Quadrat gefunden.', 'Aucun code QR trouvé dans le carré.', 'No se encontró ningún código QR dentro del cuadrado.', 'В квадрате не найден QR-код.'],
    'QR read, but it is not a 2FA (otpauth://totp) code.': ['QR kod okundu ancak bir 2FA (otpauth://totp) kodu değil.', 'Der QR-Code ist kein 2FA-Code (otpauth://totp).', 'Le code QR lu n’est pas un code 2FA (otpauth://totp).', 'El QR leído no es un código 2FA (otpauth://totp).', 'Считанный QR-код не является кодом 2FA (otpauth://totp).'],
    'Screen QR scan error.': ['Ekrandaki QR kod taranamadı.', 'QR-Code auf dem Bildschirm konnte nicht gescannt werden.', 'Impossible de scanner le code QR à l’écran.', 'No se pudo escanear el código QR de la pantalla.', 'Не удалось отсканировать QR-код на экране.'],
    'No 2FA QR code found inside the square. Align it directly over the QR code.': ['Karede 2FA QR kodu bulunamadı. Kareyi QR kodun tam üzerine getirin.', 'Kein 2FA-QR-Code im Quadrat gefunden. Richte das Quadrat genau am QR-Code aus.', 'Aucun code QR 2FA dans le carré. Alignez le carré sur le code QR.', 'No se encontró un QR de 2FA en el cuadrado. Alinéalo con el código QR.', 'В квадрате нет QR-кода 2FA. Совместите квадрат с QR-кодом.'],
    '✓ Falsefloor 2FA Saved': ['✓ 2FA Falsefloor’a kaydedildi', '✓ 2FA in Falsefloor gespeichert', '✓ 2FA enregistrée dans Falsefloor', '✓ 2FA guardada en Falsefloor', '✓ 2FA сохранена в Falsefloor'],
    'Copy code': ['Kodu kopyala', 'Code kopieren', 'Copier le code', 'Copiar código', 'Копировать код'],
    'Copy failed': ['Kopyalanamadı', 'Kopieren fehlgeschlagen', 'Échec de la copie', 'Error al copiar', 'Не удалось скопировать'],
    'Close': ['Kapat', 'Schließen', 'Fermer', 'Cerrar', 'Закрыть'],
    'Passkey': ['Geçiş anahtarı', 'Passkey', 'Clé d’accès', 'Clave de acceso', 'Ключ доступа'],
    'Create passkey?': ['Geçiş anahtarı oluşturulsun mu?', 'Passkey erstellen?', 'Créer une clé d’accès ?', '¿Crear una clave de acceso?', 'Создать ключ доступа?'],
    'Sign in with passkey': ['Geçiş anahtarıyla giriş yap', 'Mit Passkey anmelden', 'Connexion par clé d’accès', 'Acceder con clave de acceso', 'Войти с ключом доступа'],
    'Generate an ES256 passkey inside your encrypted vault.': ['Şifreli kasanızda bir ES256 geçiş anahtarı oluşturun.', 'Erstelle einen ES256-Passkey in deinem verschlüsselten Tresor.', 'Créez une clé d’accès ES256 dans votre coffre chiffré.', 'Genera una clave de acceso ES256 en tu bóveda cifrada.', 'Создайте ключ доступа ES256 в зашифрованном хранилище.'],
    'Choose a saved passkey for {rpId}': ['{rpId} için kayıtlı bir geçiş anahtarı seçin', 'Wähle einen gespeicherten Passkey für {rpId}', 'Choisissez une clé d’accès enregistrée pour {rpId}', 'Elige una clave de acceso guardada para {rpId}', 'Выберите сохранённый ключ доступа для {rpId}'],
    'Account': ['Hesap', 'Konto', 'Compte', 'Cuenta', 'Аккаунт'],
    'ES256 (P-256) · Private key stays in vault': ['ES256 (P-256) · Özel anahtar kasada kalır', 'ES256 (P-256) · Privater Schlüssel bleibt im Tresor', 'ES256 (P-256) · La clé privée reste dans le coffre', 'ES256 (P-256) · La clave privada permanece en la bóveda', 'ES256 (P-256) · Закрытый ключ остаётся в хранилище'],
    'Save in Falsefloor': ['Falsefloor’a kaydet', 'In Falsefloor speichern', 'Enregistrer dans Falsefloor', 'Guardar en Falsefloor', 'Сохранить в Falsefloor'],
    'Sign in': ['Giriş yap', 'Anmelden', 'Se connecter', 'Acceder', 'Войти'],
    'Use browser': ['Tarayıcıyı kullan', 'Browser nutzen', 'Via le navigateur', 'Usar navegador', 'Через браузер'],
  };

  // Resolve on display: watchers can outlive a change of language in the popup.
  globalThis.__ffOverlayMessages = async (sendMsg) => {
    let response;
    try {
      response = await sendMsg({ type: 'GET_UI_LANGUAGE' });
    } catch {
      return (text) => text;
    }
    const index = response?.ok ? languages.indexOf(response.language) : -1;
    if (index < 0) return (text) => text;
    return (text, fallback = text) => Object.hasOwn(messages, text) ? messages[text][index] : fallback;
  };
})();
