/**
 * CyberShield URL Guard - Background Service Worker
 */

chrome.runtime.onInstalled.addListener(() => {
  chrome.storage.sync.set({ backendUrl: 'http://localhost:5000' });
});
