const SAFE_LINK_CACHE = new Map();
const API_CHECK_TIMEOUT = 5000;

// Utility for logging
function getLogContext(functionName) {
  return {
    timestamp: new Date().toISOString(),
    level: 'info',
    logger: 'content.js',
    module: 'link-interceptor',
    function: functionName,
    line: 'n/a'
  };
}

document.addEventListener('click', handleLinkClick, true);

function handleLinkClick(event) {
  const link = event.target.closest('a');
  
  if (!link) return;
  
  const href = link.getAttribute('href');
  
  if (!href || 
      href.startsWith('#') || 
      href.startsWith('javascript:') ||
      href.startsWith('mailto:') ||
      href.startsWith('tel:')) {
    return;
  }
  
  let url;
  try {
    url = new URL(href, window.location.href).href;
  } catch (e) {
    console.error(JSON.stringify({
      ...getLogContext('handleLinkClick'),
      level: 'error',
      message: 'Invalid URL format',
      data: { href, error: e.message }
    }));
    return;
  }
  
  if (url.startsWith(window.location.origin)) {
    return;
  }

  if (SAFE_LINK_CACHE.has(url)) {
    const cachedTime = SAFE_LINK_CACHE.get(url);
    if (Date.now() - cachedTime < 24 * 60 * 60 * 1000) {
      return;
    } else {
      SAFE_LINK_CACHE.delete(url);
    }
  }

  event.preventDefault();
  event.stopPropagation();
  
  checkUrl(url);
}

async function checkUrl(url) {
  const context = getLogContext('checkUrl');
  
  console.log(JSON.stringify({
    ...context,
    message: 'Starting URL check',
    data: { url }
  }));

  try {
    const response = await new Promise((resolve, reject) => {
      const timeout = setTimeout(() => {
        reject(new Error('Check timeout'));
      }, API_CHECK_TIMEOUT);

      chrome.runtime.sendMessage(
        { type: 'CHECK_URL', url: url },
        (result) => {
          clearTimeout(timeout);
          if (chrome.runtime.lastError) {
            reject(chrome.runtime.lastError);
          } else {
            resolve(result);
          }
        }
      );
    });

    if (response.level === 'error') {
      console.log(JSON.stringify({
        ...context,
        level: 'error',
        message: 'API check returned error',
        data: response
      }));
      handleCheckError(url, response.message);
      return;
    }

    if (response.data?.isPhishing) {
      console.log(JSON.stringify({
        ...context,
        level: 'warning',
        message: 'Phishing link detected',
        data: { 
          url, 
          probability: response.data.probability,
          threatLevel: response.data.threatLevel
        }
      }));
      showPhishingWarning(url, response.data);
    } else {
      console.log(JSON.stringify({
        ...context,
        level: 'success',
        message: 'URL verified as safe',
        data: { url, probability: response.data.probability }
      }));
      markUrlSafe(url);
      window.location.href = url;
    }
  } catch (error) {
    console.log(JSON.stringify({
      ...context,
      level: 'error',
      message: error.message,
      data: {
        errorStack: error.stack,
        url
      }
    }));
    handleCheckError(url, error.message);
  }
}

function markUrlSafe(url) {
  SAFE_LINK_CACHE.set(url, Date.now());
  chrome.runtime.sendMessage({ type: 'MARK_SAFE', url: url });
}

function showPhishingWarning(url, data) {
  const warningUrl = chrome.runtime.getURL('warning.html') + 
                     '?url=' + encodeURIComponent(url) +
                     '&isPhishing=true' +
                     '&probability=' + encodeURIComponent(data.probability) +
                     '&threatLevel=' + encodeURIComponent(data.threatLevel) +
                     '&category=' + encodeURIComponent(data.category) +
                     '&reason=' + encodeURIComponent(data.reason);
  
  window.open(warningUrl, '_blank');
}

function handleCheckError(url, errorMessage) {
  const warningUrl = chrome.runtime.getURL('warning.html') + 
                     '?url=' + encodeURIComponent(url) +
                     '&error=' + encodeURIComponent(errorMessage);
  
  window.open(warningUrl, '_blank');
}
