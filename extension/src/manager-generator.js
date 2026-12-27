import {translator} from './i18n.js';
import {icon} from './manager-art.js';
import {password, passphrase, pin} from './generator.js';

const t = translator({
  'Generator':['Üreteç','Generator','Générateur','Generador','Генератор'],
  'Password':['Parola','Passwort','Mot de passe','Contraseña','Пароль'],
  'Passphrase':['Parola cümlesi','Passphrase','Phrase secrète','Frase de contraseña','Парольная фраза'],
  'PIN':['PIN','PIN','Code PIN','PIN','ПИН-код'],
  'Generated locally. Nothing is saved.':['Cihazınızda üretilir. Hiçbir şey kaydedilmez.','Lokal erstellt. Es wird nichts gespeichert.','Génération locale. Rien n’est enregistré.','Se genera en tu dispositivo. No se guarda nada.','Создаётся на устройстве. Ничего не сохраняется.'],
  'Regenerate':['Yeniden üret','Neu erstellen','Régénérer','Volver a generar','Создать заново'],
  'Copy':['Kopyala','Kopieren','Copier','Copiar','Копировать'],
  'Length':['Uzunluk','Länge','Longueur','Longitud','Длина'],
  'English words':['İngilizce kelime sayısı','Englische Wörter','Mots anglais','Palabras en inglés','Количество английских слов'],
  'Uppercase':['Büyük harf','Großbuchstaben','Majuscules','Mayúsculas','Заглавные буквы'],
  'Lowercase':['Küçük harf','Kleinbuchstaben','Minuscules','Minúsculas','Строчные буквы'],
  'Digits':['Rakamlar','Ziffern','Chiffres','Dígitos','Цифры'],
  'Symbols':['Simgeler','Sonderzeichen','Symboles','Símbolos','Символы'],
  'Avoid similar characters':['Benzer karakterleri kullanma','Ähnliche Zeichen vermeiden','Éviter les caractères similaires','Evitar caracteres similares','Исключить похожие символы'],
  'Exclude characters':['Hariç tutulacak karakterler','Zeichen ausschließen','Caractères à exclure','Excluir caracteres','Исключить символы'],
  'Choose at least one character type.':['En az bir karakter türü seçin.','Mindestens einen Zeichentyp auswählen.','Choisissez au moins un type de caractère.','Elige al menos un tipo de carácter.','Выберите хотя бы один тип символов.'],
  'Exclusions remove an entire selected character type.':['Seçilen bir türün tüm karakterleri hariç tutuldu.','Ein ausgewählter Zeichentyp ist vollständig ausgeschlossen.','Un type de caractère sélectionné est entièrement exclu.','Se ha excluido por completo un tipo de carácter seleccionado.','Исключены все символы одного из выбранных типов.'],
  'Separator':['Ayırıcı','Trennzeichen','Séparateur','Separador','Разделитель'],
  'Space':['Boşluk','Leerzeichen','Espace','Espacio','Пробел'],
  'None':['Yok','Keins','Aucun','Ninguno','Нет'],
  'Capitalize each word':['Her kelimeye büyük harfle başla','Jedes Wort großschreiben','Mettre une majuscule à chaque mot','Usar mayúscula inicial en cada palabra','Каждое слово с заглавной буквы'],
  'Use PINs only where attempts are limited.':['PIN’i yalnızca deneme sayısı sınırlıysa kullanın.','PINs nur bei begrenzten Eingabeversuchen verwenden.','Utilisez un code PIN uniquement si le nombre d’essais est limité.','Usa un PIN solo si hay un límite de intentos.','Используйте ПИН-коды только там, где число попыток ограничено.'],
  'Weak':['Zayıf','Schwach','Faible','Débil','Слабый'],
  'Moderate':['Orta','Mittel','Moyenne','Media','Средний'],
  'Strong':['Güçlü','Stark','Élevée','Fuerte','Надёжный'],
  'Very strong':['Çok güçlü','Sehr stark','Très élevée','Muy fuerte','Очень надёжный'],
  '{bits} bits of entropy':['{bits} bit entropi','{bits} Bit Entropie','{bits} bits d’entropie','{bits} bits de entropía','Энтропия: {bits} бит'],
  'Secure generation unavailable.':['Güvenli üretim kullanılamıyor.','Sichere Generierung nicht verfügbar.','Génération sécurisée indisponible.','La generación segura no está disponible.','Безопасная генерация недоступна.'],
});

export function render({root, copy, ui:{el, button}}) {
  const page = el('div', 'generator stack');
  const heading = el('div', 'spread');
  const privacy = el('small', 'muted gen-privacy', t('Generated locally. Nothing is saved.'));
  privacy.prepend(icon('shield-check'));
  heading.append(el('h1', '', t('Generator')), privacy);
  const modes = el('div', 'gen-modes');
  modes.setAttribute('role', 'group');
  modes.setAttribute('aria-label', t('Generator'));
  const preview = el('section', 'photo stack gen-preview');
  const result = el('code', 'gen-result');
  result.dir = 'ltr';
  const notice = el('div', 'gen-error');
  notice.setAttribute('role', 'alert');
  const strength = el('div', 'gen-strength');
  const grade = el('strong');
  const entropy = el('span');
  const meter = el('meter');
  meter.max = 128;
  meter.low = 50;
  meter.high = 80;
  meter.optimum = 128;
  meter.setAttribute('aria-hidden', 'true');
  strength.append(grade, meter, entropy);
  const actions = el('div', 'line gen-actions');
  const clipboard = button(t('Copy'), () => copy(result.textContent), 'primary');
  clipboard.prepend(icon('copy'));
  const regenerate = button(t('Regenerate'), generate);
  regenerate.prepend(icon('refresh-cw'));
  actions.append(regenerate, clipboard);
  preview.append(result, notice, strength, actions);
  const controls = el('section', 'panel stack gen-controls');
  page.append(heading, modes, preview, controls);
  root.append(page);

  const types = [
    {name:'Password', min:8, max:128, length:24},
    {name:'Passphrase', min:4, max:16, length:10},
    {name:'PIN', min:4, max:20, length:6},
  ];
  let current;
  const flags = el('div', 'gen-flags');
  function toggle(container, label, example, checked = false) {
    const row = el('label', 'gen-toggle');
    const input = el('input');
    input.type = 'checkbox';
    input.checked = checked;
    row.append(input, el('span', '', t(label)));
    if (example) row.append(el('code', '', example));
    container.append(row);
    return input;
  }
  const groups = {
    upper:toggle(flags, 'Uppercase', 'A–Z', true), lower:toggle(flags, 'Lowercase', 'a–z', true),
    digits:toggle(flags, 'Digits', '0–9', true), symbols:toggle(flags, 'Symbols', '!@#', true),
  };
  const ambiguous = toggle(flags, 'Avoid similar characters', '01IlOo|', true);
  const exclusions = el('label', 'gen-exclusions', t('Exclude characters'));
  const exclude = el('input');
  exclude.type = 'text';
  exclude.autocomplete = 'off';
  exclude.spellcheck = false;
  exclude.maxLength = 256;
  exclusions.append(exclude);
  const phrase = el('div', 'gen-flags');
  const separatorRow = el('label', 'gen-toggle', t('Separator'));
  const separator = el('select');
  for (const value of ['-', '.', '_', '/', ' ', '']) {
    const option = el('option', '', value === ' ' ? t('Space') : value || t('None'));
    option.value = value;
    separator.append(option);
  }
  separatorRow.append(separator);
  phrase.append(separatorRow);
  const capitalize = toggle(phrase, 'Capitalize each word');

  function generate() {
    result.textContent = '';
    clipboard.disabled = true;
    strength.hidden = true;
    notice.textContent = '';
    const {length} = current;
    let generated;
    try {
      if (current.name === 'Password') {
        generated = password({length, groups:Object.keys(groups).filter(key => groups[key].checked),
          ambiguous:ambiguous.checked, exclude:exclude.value});
      } else if (current.name === 'Passphrase') {
        generated = passphrase({length, separator:separator.value, capitalize:capitalize.checked});
      } else {
        generated = pin(length);
      }
    } catch (error) {
      notice.textContent = t(error.message === 'groups' ? 'Choose at least one character type.' :
        error.message === 'exclude' ? 'Exclusions remove an entire selected character type.' : 'Secure generation unavailable.');
      return;
    }
    const {value, bits} = generated;
    result.textContent = value;
    clipboard.disabled = false;
    strength.hidden = false;
    grade.textContent = t(bits < 50 ? 'Weak' : bits < 80 ? 'Moderate' : bits < 128 ? 'Strong' : 'Very strong');
    meter.value = Math.min(bits, meter.max);
    entropy.textContent = t('{bits} bits of entropy', {bits});
  }

  function select(type) {
    current = type;
    for (const item of types) item.button.setAttribute('aria-pressed', String(item === current));
    const row = el('label', 'gen-length');
    const length = el('strong', '', String(type.length));
    length.setAttribute('aria-hidden', 'true');
    const range = el('input');
    Object.assign(range, {type:'range', min:type.min, max:type.max, value:type.length});
    range.oninput = () => {
      type.length = range.valueAsNumber;
      length.textContent = range.value;
    };
    row.append(el('span', '', t(type.name === 'Passphrase' ? 'English words' : 'Length')), range, length);
    controls.replaceChildren(row);
    if (type.name === 'Password') controls.append(flags, exclusions);
    else if (type.name === 'Passphrase') controls.append(phrase);
    else controls.append(el('div', 'muted', t('Use PINs only where attempts are limited.')));
    generate();
  }
  controls.addEventListener('input', generate);
  for (const type of types) {
    type.button = button(t(type.name), () => select(type));
    modes.append(type.button);
  }
  select(types[0]);
}
