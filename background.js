const API_ENDPOINT = 'http://192.168.1.90:8000/api/v1/predict'; // Replace with your API
const WHITELIST_DURATION = 24 * 60 * 60 * 1000; // 24 hours
const PHISHING_THRESHOLD = 0.5; // 50% probability threshold

let safeUrlCache = new Map();

// Utility function to get structured log format
function getLogContext() {
  const stack = new Error().stack.split('\n');
  const caller = stack[2] || '';
  const match = caller.match(/at (\w+)/);
  const functionName = match ? match[1] : 'unknown';
  const lineMatch = caller.match(/:(\d+)/);
  const lineNumber = lineMatch ? lineMatch[1] : 'n/a';
  
  return {
    timestamp: new Date().toISOString(),
    logger: 'background.js',
    module: 'phishing-checker',
    function: functionName,
    line: lineNumber
  };
}

// Listen for messages from content script
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === 'CHECK_URL') {
    checkUrlWithAPI(message.url)
      .then(result => sendResponse(result))
      .catch(error => sendResponse(formatErrorResponse(error, 'message-listener')));
    return true;
  } else if (message.type === 'MARK_SAFE') {
    safeUrlCache.set(message.url, Date.now());
    sendResponse({
      timestamp: new Date().toISOString(),
      level: 'info',
      logger: 'background.js',
      message: 'URL marked as safe',
      module: 'phishing-checker',
      function: 'message-listener',
      line: 'n/a',
      data: { url: message.url }
    });
  } else if (message.type === 'CHECK_SAFE') {
    const context = getLogContext();
    if (safeUrlCache.has(message.url)) {
      const cachedTime = safeUrlCache.get(message.url);
      if (Date.now() - cachedTime < WHITELIST_DURATION) {
        sendResponse({
          ...context,
          level: 'info',
          message: 'URL found in safe cache',
          data: { isSafe: true, url: message.url }
        });
        return;
      }
    }
    sendResponse({
      ...context,
      level: 'info',
      message: 'URL not in cache',
      data: { isSafe: false, url: message.url }
    });
  }
});

// Intercept navigation (for address bar entries)
chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  if (details.frameId !== 0) return;
  
  const url = details.url;
  
  // Skip extension pages and local URLs
  if (url.startsWith('chrome://') || 
      url.startsWith('chrome-extension://') ||
      url.startsWith('about:') ||
      url.includes('/warning.html')) {
    return;
  }

  // Check cache
  if (safeUrlCache.has(url)) {
    const cachedTime = safeUrlCache.get(url);
    if (Date.now() - cachedTime < WHITELIST_DURATION) {
      return;
    }
  }

  // Redirect to warning page
  const warningUrl = chrome.runtime.getURL('warning.html') + 
                     '?url=' + encodeURIComponent(url) +
                     '&tabId=' + details.tabId;
  
  chrome.tabs.update(details.tabId, { url: warningUrl });
});

async function checkUrlWithAPI(url) {
  const context = getLogContext();
  
  try {
    const response = await fetch(API_ENDPOINT, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ url: url })
    });

    if (!response.ok) {
      throw new Error(`API responded with status ${response.status}`);
    }

    const data = await response.json();
    
    // Parse API response
    const probability = data.probability || data.confidence || 0;
    const isPhishing = probability >= PHISHING_THRESHOLD;
    
    // Map threat level if provided
    const threatLevel = data.threat_level || getThreatLevel(probability);
    
    const resultData = {
      isPhishing: isPhishing,
      probability: probability,
      confidence: data.confidence || probability,
      threatLevel: threatLevel,
      reason: data.message || 'Unknown',
      category: getThreatCategory(threatLevel),
      url: url,
      apiTimestamp: data.timestamp
    };
    
    console.log(JSON.stringify({
      ...context,
      level: isPhishing ? 'warning' : 'success',
      message: `URL check completed - ${isPhishing ? 'PHISHING' : 'SAFE'}`,
      data: resultData
    }));
    
    return {
      timestamp: new Date().toISOString(),
      level: isPhishing ? 'warning' : 'success',
      logger: 'background.js',
      message: data.message || (isPhishing ? 'Phishing detected' : 'URL is safe'),
      module: 'phishing-checker',
      function: 'checkUrlWithAPI',
      line: context.line,
      data: resultData
    };
  } catch (error) {
    console.log(JSON.stringify({
      ...context,
      level: 'error',
      message: 'API check failed',
      data: { error: error.message, url }
    }));
    return formatErrorResponse(error, 'checkUrlWithAPI');
  }
}

function getThreatLevel(probability) {
  if (probability >= 0.9) return 'CRITICAL';
  if (probability >= 0.7) return 'HIGH';
  if (probability >= 0.5) return 'MEDIUM';
  if (probability >= 0.3) return 'LOW';
  return 'SAFE';
}

function getThreatCategory(threatLevel) {
  const categories = {
    'CRITICAL': 'Confirmed Phishing',
    'HIGH': 'Highly Likely Phishing',
    'MEDIUM': 'Possible Phishing',
    'LOW': 'Suspicious',
    'SAFE': 'Safe'
  };
  return categories[threatLevel] || 'Unknown';
}

function formatErrorResponse(error, functionName) {
  const context = getLogContext();
  
  return {
    timestamp: new Date().toISOString(),
    level: 'error',
    logger: 'background.js',
    message: error.message || 'Unknown error occurred',
    module: 'phishing-checker',
    function: functionName,
    line: context.line,
    data: {
      errorStack: error.stack,
      errorType: error.name
    }
  };
}
