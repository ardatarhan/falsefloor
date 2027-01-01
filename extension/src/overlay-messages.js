// Classic script shared only by Falsefloor's isolated-world overlays.
(() => {
  if (globalThis.__ffOverlayMessages) return;

  // Translations live in the one central catalog. The background resolves the
  // current language on every display, so watchers survive a language change.
  globalThis.__ffOverlayMessages = async (sendMsg) => {
    let response;
    try {
      response = await sendMsg({ type: 'GET_OVERLAY_MESSAGES' });
    } catch {
      return (text) => text;
    }
    if (!response?.ok || !response.messages || typeof response.messages !== 'object') {
      return (text) => text;
    }
    const messages = response.messages;
    return (text, fallback = text) => Object.hasOwn(messages, text) ? messages[text] : fallback;
  };
})();
