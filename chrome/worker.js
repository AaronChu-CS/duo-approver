const inFlight = new Set();
chrome.runtime.onMessage.addListener((message, sender, respond) => {
  let url;
  try { url = new URL(sender.url); } catch { return false; }
  if (sender.id !== chrome.runtime.id || !sender.tab || url.protocol !== 'https:' ||
      !/^api-[a-z0-9]+\.duosecurity\.com$/i.test(url.hostname) ||
      (url.port && url.port !== '443') || !url.pathname.startsWith('/frame/') ||
      !['verify', 'push'].includes(message?.action)) return false;
  if (message.action === 'verify' &&
      (typeof message.code !== 'string' || !/^[0-9]{3,6}$/.test(message.code))) return false;
  if (message.action === 'push' && 'code' in message) return false;
  const tabId = sender.tab.id;
  if (inFlight.has(tabId)) { respond({ok: false}); return false; }
  inFlight.add(tabId);
  chrome.action.setBadgeText({tabId, text: '…'});
  chrome.runtime.sendNativeMessage('local.duo.number_verification', {
    action: message.action, host: url.hostname,
    ...(message.action === 'verify' ? {code: message.code} : {})
  }, result => {
    const error = chrome.runtime.lastError;
    inFlight.delete(tabId);
    const ok = !error && result?.ok === true;
    chrome.action.setBadgeText({tabId, text: ok ? 'OK' : result?.needs_code ? '#' : '!'});
    chrome.action.setTitle({tabId, title: ok ? 'Duo accepted an approval response; check login completed.' :
      (error ? 'Local Duo helper unavailable. Check install-chrome setup.' :
        result?.error || 'Duo did not confirm approval.')});
    respond({ok, needs_code: result?.needs_code === true});
  });
  return true;
});
