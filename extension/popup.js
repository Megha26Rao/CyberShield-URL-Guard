document.getElementById('backend').value = 'http://localhost:5000';
chrome.storage.sync.get(['backendUrl'], (r) => {
  if (r.backendUrl) document.getElementById('backend').value = r.backendUrl;
});
document.getElementById('save').addEventListener('click', () => {
  const url = document.getElementById('backend').value.replace(/\/$/, '');
  chrome.storage.sync.set({ backendUrl: url || 'http://localhost:5000' });
  document.getElementById('save').textContent = 'Saved!';
  setTimeout(() => { document.getElementById('save').textContent = 'Save Settings'; }, 1500);
});
