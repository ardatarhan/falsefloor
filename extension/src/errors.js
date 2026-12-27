import {translator} from './i18n.js';
import account from './errors-account.js';
import vault from './errors-vault.js';

// Translate only known diagnostics, not user content or arbitrary OS messages.
const messages = {...account, ...vault,
  'Invalid host vault size limit.':['Geçersiz kasa boyutu sınırı.','Ungültiges Größenlimit.','Limite de taille incorrecte.','Límite de tamaño no válido.','Некорректный предел размера.'],
  'Invalid vault record.':['Geçersiz kasa kaydı.','Ungültiger Eintrag.','Entrée incorrecte.','Registro no válido.','Некорректная запись.'],
  'Record not found.':['Kayıt bulunamadı.','Eintrag nicht gefunden.','Entrée introuvable.','Registro no encontrado.','Запись не найдена.'],
  'Invalid file.':['Geçersiz dosya.','Ungültige Datei.','Fichier incorrect.','Archivo no válido.','Некорректный файл.'],
  'Passwords are not duplicates.':['Kayıtlar aynı değil.','Keine Duplikate.','Entrées différentes.','Las entradas son distintas.','Записи не совпадают.'],
  'External backup unavailable':['Harici yedekleme kullanılamıyor','Externe Sicherung nicht verfügbar','Sauvegarde externe indisponible','Copia externa no disponible','Внешняя копия недоступна'],
  'Invalid vault transfer.':['Kasa aktarımı geçersiz.','Ungültige Übertragung.','Transfert incorrect.','Transferencia no válida.','Некорректная передача.'],
  'Vault transfer failed.':['Kasa aktarılamadı.','Übertragung fehlgeschlagen.','Échec du transfert.','Error de transferencia.','Ошибка передачи.'],
  'Vault transfer interrupted.':['Kasa aktarımı kesildi.','Übertragung unterbrochen.','Transfert interrompu.','Transferencia interrumpida.','Передача прервана.'],
  'Daily backup failed: {error}': ['Günlük yedekleme başarısız: {error}', 'Tägliche Sicherung fehlgeschlagen: {error}', 'Échec de la sauvegarde quotidienne : {error}', 'Falló la copia diaria: {error}', 'Ошибка ежедневной копии: {error}'],
  'Backup restored. Check biometric and security settings: {error}': ['Yedek geri yüklendi. Biyometri ve güvenlik ayarlarını kontrol edin: {error}', 'Sicherung wiederhergestellt. Biometrie und Sicherheit prüfen: {error}', 'Sauvegarde restaurée. Vérifiez la biométrie et la sécurité : {error}', 'Copia restaurada. Comprueba la biometría y la seguridad: {error}', 'Копия восстановлена. Проверьте биометрию и безопасность: {error}'],
  'Argon2 failed to execute: {error}': ['Argon2 çalıştırılamadı: {error}', 'Argon2 fehlgeschlagen: {error}', 'Échec d’Argon2 : {error}', 'Error de Argon2: {error}', 'Ошибка Argon2: {error}'],
  'Vault unreadable: {error}': ['Kasa okunamıyor: {error}', 'Tresor nicht lesbar: {error}', 'Coffre illisible : {error}', 'Bóveda ilegible: {error}', 'Не удалось прочитать хранилище: {error}'],
  'Malformed device key: {error}': ['Cihaz anahtarı bozuk: {error}', 'Geräteschlüssel ungültig: {error}', 'Clé d’appareil incorrecte : {error}', 'Clave del dispositivo incorrecta: {error}', 'Неверный формат ключа устройства: {error}'],
  'Device key unreadable: {error}': ['Cihaz anahtarı okunamıyor: {error}', 'Geräteschlüssel nicht lesbar: {error}', 'Clé d’appareil illisible : {error}', 'Clave del dispositivo ilegible: {error}', 'Не удалось прочитать ключ устройства: {error}'],
  'Invalid container size: {size}': ['Geçersiz kasa boyutu: {size}', 'Ungültige Containergröße: {size}', 'Taille de conteneur incorrecte : {size}', 'Tamaño de contenedor no válido: {size}', 'Недопустимый размер контейнера: {size}'],
  'Vault capacity exceeded ({used} / {limit} bytes). Remove old items to free space.': ['Kasa dolu ({used} / {limit} bayt). Yer açmak için eski kayıtları silin.', 'Tresor voll ({used} / {limit} Bytes). Alte Einträge löschen, um Platz zu schaffen.', 'Coffre plein ({used} / {limit} octets). Supprimez des entrées pour libérer de l’espace.', 'Bóveda llena ({used} / {limit} bytes). Elimina entradas antiguas para liberar espacio.', 'Хранилище переполнено ({used} / {limit} байт). Удалите старые записи.'],
};
const t = translator(messages);
const prefixes = Object.keys(messages).filter(key => key.endsWith('{error}')).map(key => key.slice(0,-7));

export function translateError(text) {
  if (typeof text !== 'string') return text;
  if (Object.hasOwn(messages, text)) return t(text);
  for (const prefix of prefixes) {
    if (text.startsWith(prefix)) return t(prefix + '{error}', {error:t(text.slice(prefix.length))});
  }
  const capacity = /^Vault capacity exceeded \((\d+) \/ (\d+) bytes\)\./.exec(text);
  if (capacity) return t('Vault capacity exceeded ({used} / {limit} bytes). Remove old items to free space.', {used:capacity[1],limit:capacity[2]});
  if (text.startsWith('Invalid container size: ')) return t('Invalid container size: {size}', {size:text.slice(24)});
  return text;
}
