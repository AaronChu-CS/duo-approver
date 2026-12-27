const status = document.getElementById('status');
const last = document.getElementById('last');
const button = document.getElementById('check');
function check() {
  button.disabled = true;
  status.textContent = 'Checking the local connection…';
  last.textContent = '';
  chrome.runtime.sendNativeMessage('local.duo.number_verification', {action: 'health'}, result => {
    const error = chrome.runtime.lastError;
    button.disabled = false;
    if (error) {
      status.textContent = 'Local helper unavailable. Reload this extension and check install-chrome setup.';
      return;
    }
    if (!result?.ok) {
      status.textContent = result?.error || 'Connection check failed.';
      return;
    }
    status.textContent = `Connected to Duo. Pending requests for this device: ${result.pending}.`;
    const previous = result.last_result;
    if (previous) {
      const time = new Date(previous.time).toLocaleString();
      last.textContent = previous.ok ? `Last approval response accepted: ${time}. Confirm the website completed login.` :
        `Last attempt (${time}): ${previous.error}`;
    } else {
      last.textContent = 'No approval attempt recorded for this enrollment yet.';
    }
  });
}
button.addEventListener('click', check);
check();
