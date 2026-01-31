/**
 * CyberShield URL Guard - Content Script
 * Detects link hover events and displays real-time risk indicators
 */

(function () {
  'use strict';

  const DEBOUNCE_MS = 150;
  const TOOLTIP_DELAY_MS = 300;
  let hoverTimeout = null;
  let currentTooltip = null;

  // Get backend URL from storage (configurable in popup)
  function getBackendUrl() {
    return new Promise((resolve) => {
      chrome.storage.sync.get({ backendUrl: 'http://localhost:5000' }, (items) => {
        resolve(items.backendUrl);
      });
    });
  }

  // Find the actual URL for a link (handles mailto:, javascript:, etc.)
  function getLinkTarget(el) {
    const link = el.closest('a');
    if (!link) return null;
    const href = link.getAttribute('href') || link.href;
    if (!href || href.startsWith('javascript:') || href.startsWith('mailto:') || href.startsWith('tel:')) {
      return null;
    }
    try {
      const url = link.href ? new URL(link.href) : new URL(href, window.location.origin);
      return url.href;
    } catch {
      return null;
    }
  }

  // Create or update tooltip element
  function showTooltip(riskData, rect, anchorEl) {
    hideTooltip();

    const tooltip = document.createElement('div');
    tooltip.id = 'cybershield-tooltip';
    tooltip.className = `cybershield-tooltip cybershield-${riskData.level}`;

    const levelLabels = {
      safe: { icon: '✓', label: 'Low Risk', color: '#10b981' },
      caution: { icon: '⚠', label: 'Caution', color: '#f59e0b' },
      warning: { icon: '⚡', label: 'Suspicious', color: '#ef4444' },
      danger: { icon: '🛑', label: 'High Risk', color: '#dc2626' },
    };

    const config = levelLabels[riskData.level] || levelLabels.caution;

    tooltip.innerHTML = `
      <div class="cybershield-header" style="border-color: ${config.color}">
        <span class="cybershield-icon">${config.icon}</span>
        <span class="cybershield-label">${config.label}</span>
        <span class="cybershield-score">Score: ${riskData.score}/100</span>
      </div>
      <div class="cybershield-body">
        <div class="cybershield-url">${escapeHtml(truncateUrl(riskData.url, 50))}</div>
        ${riskData.factors.length ? `
          <div class="cybershield-factors">
            <strong>Risk factors:</strong>
            <ul>${riskData.factors.map(f => `<li>${escapeHtml(f)}</li>`).join('')}</ul>
          </div>
        ` : ''}
        ${riskData.education ? `
          <div class="cybershield-education">
            <strong>💡 Learn more:</strong>
            <p>${escapeHtml(riskData.education)}</p>
          </div>
        ` : ''}
      </div>
    `;

    document.body.appendChild(tooltip);
    currentTooltip = { el: tooltip, anchor: anchorEl };

    positionTooltip(tooltip, rect);
  }

  function truncateUrl(url, maxLen) {
    if (url.length <= maxLen) return url;
    return url.substring(0, maxLen - 3) + '...';
  }

  function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
  }

  function positionTooltip(tooltip, rect) {
    const padding = 8;
    const viewport = { w: window.innerWidth, h: window.innerHeight };
    const tooltipRect = tooltip.getBoundingClientRect();

    let left = rect.left + (rect.width / 2) - (tooltipRect.width / 2);
    let top = rect.bottom + padding;

    if (left < padding) left = padding;
    if (left + tooltipRect.width > viewport.w - padding) left = viewport.w - tooltipRect.width - padding;
    if (top + tooltipRect.height > viewport.h - padding) {
      top = rect.top - tooltipRect.height - padding;
    }
    if (top < padding) top = rect.bottom + padding;

    tooltip.style.left = `${left}px`;
    tooltip.style.top = `${top}px`;
    tooltip.style.visibility = 'visible';
  }

  function hideTooltip() {
    if (currentTooltip?.el?.parentNode) {
      currentTooltip.el.remove();
    }
    currentTooltip = null;
  }

  async function analyzeUrl(url, anchorEl) {
    try {
      const backendUrl = await getBackendUrl();
      const response = await fetch(`${backendUrl}/api/analyze`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url, page_url: window.location.href }),
      });

      if (!response.ok) {
        throw new Error('Analysis failed');
      }

      const data = await response.json();
      const rect = anchorEl.getBoundingClientRect();
      showTooltip(data, rect, anchorEl);
    } catch (err) {
      // Fallback: client-side quick check if backend unavailable
      const quickCheck = await quickClientCheck(url);
      const rect = anchorEl.getBoundingClientRect();
      showTooltip(quickCheck, rect, anchorEl);
    }
  }

  function quickClientCheck(url) {
    const factors = [];
    let score = 0;

    try {
      const u = new URL(url);

      if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(u.hostname)) {
        factors.push('URL uses IP address instead of domain name');
        score += 25;
      }

      const parts = u.hostname.split('.');
      if (parts.length > 4) {
        factors.push('Excessive subdomains may indicate spoofing');
        score += 15;
      }

      const suspicious = ['login', 'account', 'secure', 'update', 'verify', 'signin', 'banking'];
      const lower = u.hostname.toLowerCase();
      if (suspicious.some(s => lower.includes(s)) && !['paypal', 'google', 'microsoft', 'apple'].some(t => lower.includes(t))) {
        factors.push('Suspicious keywords in domain');
        score += 20;
      }

      if (u.protocol === 'http:' && lower.includes('login')) {
        factors.push('Login page without HTTPS is insecure');
        score += 30;
      }

      if (u.href.length > 200) {
        factors.push('Unusually long URL may hide redirect');
        score += 10;
      }

      const level = score >= 60 ? 'danger' : score >= 40 ? 'warning' : score >= 20 ? 'caution' : 'safe';
      return {
        url,
        score: Math.min(100, score),
        level,
        factors,
        education: 'Install CyberShield backend for full heuristic analysis and awareness mapping.',
      };
    } catch {
      return {
        url,
        score: 50,
        level: 'caution',
        factors: ['Could not parse URL'],
        education: 'When in doubt, verify the URL through official channels.',
      };
    }
  }

  function onLinkHover(e) {
    const link = e.target.closest('a');
    if (!link) {
      hideTooltip();
      return;
    }

    const url = getLinkTarget(e.target);
    if (!url) {
      hideTooltip();
      return;
    }

    clearTimeout(hoverTimeout);
    hoverTimeout = setTimeout(async () => {
      await analyzeUrl(url, link);
    }, TOOLTIP_DELAY_MS);
  }

  function onLinkLeave(e) {
    const link = e.target.closest('a');
    if (!link) return;

    clearTimeout(hoverTimeout);

    const related = e.relatedTarget;
    if (related && link.contains(related)) return;
    if (related && (currentTooltip?.el === related || currentTooltip?.el?.contains(related))) return;

    hideTooltip();
  }

  function onTooltipLeave(e) {
    const tooltip = document.getElementById('cybershield-tooltip');
    if (tooltip && !tooltip.contains(e.relatedTarget)) {
      hideTooltip();
    }
  }

  document.addEventListener('mouseover', onLinkHover, { passive: true });
  document.addEventListener('mouseout', onLinkLeave, { passive: true });
  document.addEventListener('mouseover', (e) => {
    if (e.target.id === 'cybershield-tooltip' || e.target.closest('#cybershield-tooltip')) {
      document.getElementById('cybershield-tooltip')?.addEventListener('mouseout', onTooltipLeave, { once: true });
    }
  }, { passive: true });

  window.addEventListener('scroll', hideTooltip, { passive: true });
})();
