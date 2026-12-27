(() => {
  if (!/^api-[a-z0-9]+\.duosecurity\.com$/i.test(location.hostname)) return;
  const submitted = new Set();
  let pending = false;
  let timer;
  let retryWhenIdle = false;
  const visible = element => element.getClientRects().length &&
    getComputedStyle(element).visibility !== 'hidden';
  function check() {
    if (pending) { retryWhenIdle = true; return; }
    const values = [...document.querySelectorAll('.verification-code')]
      .filter(visible)
      .map(element => element.innerText.replace(/\s/g, ''))
      .filter(value => /^[0-9]{3,6}$/.test(value));
    const unique = [...new Set(values)];
    if (unique.length > 1) return;
    let message;
    if (unique.length === 1) {
      message = {action: 'verify', code: unique[0]};
    } else {
      // Only the ordinary-push waiting screen, never a login method selector.
      const heading = [...document.querySelectorAll('h1, h2, [role="heading"]')]
        .filter(visible).map(element => element.innerText).join(' ');
      const body = document.body?.innerText || '';
      if (!/open duo mobile|check (?:for (?:a )?duo push|your (?:phone|device))/i.test(heading) ||
          !/approve|notification|sent a push/i.test(body) ||
          /enter (?:the |a )?(?:verification )?code|enter.*duo mobile/i.test(heading)) return;
      message = {action: 'push'};
    }
    const key = message.action + ':' + (message.code || '');
    if (submitted.has(key)) return;
    // No automatic retries for a rejected request. A fresh login page starts over.
    submitted.add(key);
    pending = true;
    chrome.runtime.sendMessage(message, () => {
      void chrome.runtime.lastError;
      pending = false;
      if (retryWhenIdle) {
        retryWhenIdle = false;
        check();
      }
    });
  }
  const observer = new MutationObserver(() => {
    // Throttle rather than debounce: animations must not starve detection forever.
    if (!timer) timer = setTimeout(() => { timer = null; check(); }, 200);
  });
  observer.observe(document.documentElement, {childList: true, subtree: true, characterData: true, attributes: true});
  check();
})();
