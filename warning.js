const urlParams = new URLSearchParams(window.location.search);
const targetUrl = urlParams.get('url');
const isPhishing = urlParams.get('isPhishing') === 'true';
const probability = parseFloat(urlParams.get('probability')) || 0;
const threatLevel = urlParams.get('threatLevel') || 'UNKNOWN';
const category = urlParams.get('category') || 'Unknown';
const reason = urlParams.get('reason') || 'Unknown';
const errorMessage = urlParams.get('error');

function getLogContext(functionName) {
  return {
    timestamp: new Date().toISOString(),
    level: 'info',
    logger: 'warning.html',
    module: 'warning-page',
    function: functionName,
    line: 'n/a'
  };
}

// Get threat color based on level
function getThreatColor(threatLevel) {
  const colors = {
    'CRITICAL': '#dc2626',
    'HIGH': '#ea580c',
    'MEDIUM': '#f59e0b',
    'LOW': '#eab308',
    'SAFE': '#10b981'
  };
  return colors[threatLevel] || '#6b7280';
}

const states = {
  loading: document.getElementById('loading'),
  safe: document.getElementById('safe'),
  warning: document.getElementById('warning'),
  error: document.getElementById('error')
};

if (!targetUrl) {
  showError('Invalid URL parameter');
} else if (errorMessage) {
  showError(errorMessage);
} else if (isPhishing) {
  showWarning({ 
    isPhishing: true, 
    probability, 
    threatLevel,
    category, 
    reason 
  });
} else {
  showState('loading');
  document.getElementById('checking-url').textContent = targetUrl;
  checkUrl();
}

function showState(stateName) {
  Object.values(states).forEach(el => el.classList.add('hidden'));
  states[stateName].classList.remove('hidden');
}

async function checkUrl() {
  const context = getLogContext('checkUrl');
  
  try {
    const response = await chrome.runtime.sendMessage({
      type: 'CHECK_URL',
      url: targetUrl
    });

    console.log(JSON.stringify({
      ...context,
      message: 'Received API response',
      data: response
    }));

    if (response.level === 'error') {
      showError(response.message);
      return;
    }

    if (response.data?.isPhishing) {
      showWarning(response.data);
    } else {
      showSafe();
    }
  } catch (error) {
    console.log(JSON.stringify({
      ...context,
      level: 'error',
      message: error.message,
      data: { errorStack: error.stack }
    }));
    showError(error.message);
  }
}

function showSafe() {
  const context = getLogContext('showSafe');
  
  console.log(JSON.stringify({
    ...context,
    level: 'success',
    message: 'Showing safe state',
    data: { url: targetUrl }
  }));

  showState('safe');
  document.getElementById('safe-url').textContent = targetUrl;
  
  chrome.runtime.sendMessage({
    type: 'MARK_SAFE',
    url: targetUrl
  });

  const proceedBtn = document.getElementById('proceed-btn');
  let countdown = 2;
  
  const timer = setInterval(() => {
    countdown--;
    proceedBtn.textContent = `Continue to Website (${countdown})`;
    if (countdown === 0) {
      clearInterval(timer);
      redirectToTarget();
    }
  }, 1000);

  proceedBtn.onclick = () => {
    clearInterval(timer);
    redirectToTarget();
  };
}

function showWarning(data) {
  const context = getLogContext('showWarning');
  
  console.log(JSON.stringify({
    ...context,
    level: 'warning',
    message: 'Showing phishing warning',
    data: { 
      url: targetUrl, 
      probability: data.probability,
      threatLevel: data.threatLevel
    }
  }));

  showState('warning');
  
  document.getElementById('warning-url').textContent = targetUrl;
  
  // Display probability as percentage
  const probabilityPercent = Math.round(data.probability * 100);
  document.getElementById('confidence').textContent = `${probabilityPercent}%`;
  
  // Display threat level with color
  const threatLevelEl = document.getElementById('category');
  threatLevelEl.textContent = data.threatLevel || 'UNKNOWN';
  threatLevelEl.style.color = getThreatColor(data.threatLevel);
  threatLevelEl.style.fontWeight = 'bold';
  
  document.getElementById('reason').textContent = data.reason || 'This link has been identified as potentially malicious.';
  
  // Update confidence bar with dynamic color
  const confidenceFill = document.getElementById('confidence-fill');
  confidenceFill.style.width = `${data.probability * 100}%`;
  confidenceFill.style.backgroundColor = getThreatColor(data.threatLevel);

  document.getElementById('go-back-btn').onclick = () => {
    console.log(JSON.stringify({
      ...context,
      message: 'User chose to go back'
    }));
    window.history.back();
  };

  document.getElementById('proceed-anyway-btn').onclick = () => {
    if (confirm('Are you absolutely sure you want to proceed? This site has been flagged as dangerous.')) {
      console.log(JSON.stringify({
        ...context,
        level: 'warning',
        message: 'User chose to proceed anyway',
        data: { url: targetUrl, threatLevel: data.threatLevel }
      }));
      redirectToTarget();
    }
  };
}

function showError(message) {
  const context = getLogContext('showError');
  
  console.log(JSON.stringify({
    ...context,
    level: 'error',
    message: 'Showing error state',
    data: { errorMessage: message, url: targetUrl }
  }));

  showState('error');
  document.getElementById('error-url').textContent = targetUrl;
  document.getElementById('error-message').textContent = message;

  document.getElementById('retry-btn').onclick = checkUrl;
  document.getElementById('proceed-unverified-btn').onclick = redirectToTarget;
}

function redirectToTarget() {
  const context = getLogContext('redirectToTarget');
  
  console.log(JSON.stringify({
    ...context,
    level: 'info',
    message: 'Redirecting to target URL',
    data: { url: targetUrl }
  }));

  window.location.href = targetUrl;
}
