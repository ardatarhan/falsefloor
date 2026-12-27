// Applies the saved accent theme before first paint (external file: extension CSP forbids inline scripts).
(function () {
  try {
    var t = localStorage.getItem('ks_theme');
    if (['gold', 'sapphire', 'titanium', 'emerald', 'violet'].includes(t)) {
      document.documentElement.setAttribute('data-theme', t);
    }
  } catch (e) {
    /* default theme */
  }
})();
