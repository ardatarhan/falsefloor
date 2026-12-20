// Applies the saved accent theme before first paint (external file: extension CSP forbids inline scripts).
(function () {
  try {
    var t = localStorage.getItem('ks_theme');
    if (t === 'gold' || t === 'sapphire' || t === 'titanium') {
      document.documentElement.setAttribute('data-theme', t);
    }
  } catch (e) {
    /* default theme */
  }
})();
