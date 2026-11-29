// Reliability helpers for webpsexploit.
// Keeps the exploit flow honest: records per-chain results, recommends a better
// chain only when local evidence supports it, and drops expensive UI effects
// while an exploit attempt is running.

var WK_RELIABILITY = {
    minAttemptsForAdvice: 3,
    minRateImprovement: 0.15,
    maxAutoRetries: 5,
    retryBackoff: [5, 8, 12, 18, 25, 35]
};

// Window-scoped so a page reload (needed after some failures) always clears it.
var WK_JB_RUNNING = false;

function isJailbreakRunning() {
    return WK_JB_RUNNING === true;
}

function setJailbreakRunning(running) {
    WK_JB_RUNNING = running === true;
}

function getSafeRetryDelay(baseSeconds) {
    var base = Number(baseSeconds) || 0;
    var attempts = storage.session.getNumber('jbSessionAttempts', 0);
    if (attempts <= 0) return base;
    var idx = attempts - 1;
    if (idx >= WK_RELIABILITY.retryBackoff.length) idx = WK_RELIABILITY.retryBackoff.length - 1;
    return Math.max(base, WK_RELIABILITY.retryBackoff[idx]);
}

function shouldStopAutoRetry() {
    var attempts = storage.session.getNumber('jbSessionAttempts', 0);
    if (attempts < WK_RELIABILITY.maxAutoRetries) return false;

    storage.set('autoJbRetry', false);
    storage.session.set('autoJbRetry', false);
    if (typeof log === 'function') {
        log('Auto-retry paused after ' + attempts + ' attempts. Cold-boot the console before trying again.', 'yellow');
    }
    renderRecoveryHint();
    return true;
}

function wkReadChainStats(chainId) {
    var empty = { attempts: 0, success: 0, lastAttempt: 0 };
    if (chainId === null || chainId === undefined || chainId === '') return empty;
    try {
        var raw = localStorage.getItem('chainStats_' + chainId);
        if (!raw) return empty;
        var parsed = JSON.parse(raw);
        if (!parsed || typeof parsed !== 'object') return empty;
        return {
            attempts: Number(parsed.attempts) || 0,
            success: Number(parsed.success) || 0,
            lastAttempt: Number(parsed.lastAttempt) || 0
        };
    } catch (e) {
        return empty;
    }
}

function wkWriteChainStats(chainId, stats) {
    try {
        localStorage.setItem('chainStats_' + chainId, JSON.stringify(stats));
    } catch (e) {
        // Storage can be unavailable in private/legacy browser modes.
    }
}

function wkChainRate(stats) {
    if (!stats || !stats.attempts) return 0;
    return stats.success / stats.attempts;
}

function recordChainAttempt(chainId) {
    if (chainId === null || chainId === undefined || chainId === '') return;
    var stats = wkReadChainStats(chainId);
    stats.attempts += 1;
    stats.lastAttempt = new Date().getTime();
    wkWriteChainStats(chainId, stats);
    try {
        storage.session.set('lastChainAttempt', chainId);
    } catch (e) { }
    renderChainStats();
}

function recordChainSuccess(chainId) {
    if (chainId === null || chainId === undefined || chainId === '') return;
    var stats = wkReadChainStats(chainId);
    stats.success += 1;
    wkWriteChainStats(chainId, stats);
    renderChainStats();
}

function resetChainStats() {
    for (var id = 0; id <= 10; id++) {
        try { localStorage.removeItem('chainStats_' + id); } catch (e) { }
    }
    renderChainStats();
}

function getSmartChain() {
    return storage.getBoolean('smartChain', true);
}

function setSmartChain(checked) {
    storage.set('smartChain', checked);
    var input = document.getElementById('smartChainInput');
    if (input) input.checked = checked;
    renderChainStats();
}

function getBestChainForFirmware(fw) {
    var current = (typeof user !== 'undefined' && user.exploitChain !== null) ? user.exploitChain : null;
    var currentStats = wkReadChainStats(current);
    if (currentStats.attempts < WK_RELIABILITY.minAttemptsForAdvice) return null;

    var available = getAvailableChains(fw);
    var currentRate = wkChainRate(currentStats);
    var bestId = null;
    var bestRate = -1;

    for (var i = 0; i < available.length; i++) {
        var id = available[i];
        if (id === current) continue;
        var stats = wkReadChainStats(id);
        if (stats.attempts < WK_RELIABILITY.minAttemptsForAdvice) continue;
        var rate = wkChainRate(stats);
        if (rate >= 0.5 && rate > bestRate) {
            bestRate = rate;
            bestId = id;
        }
    }

    if (bestId === null) return null;
    if (bestRate <= currentRate + WK_RELIABILITY.minRateImprovement) return null;
    return bestId;
}

function maybeSwitchToBetterChain(fw) {
    if (!getSmartChain()) return false;
    if (!fw) return false;

    var best = getBestChainForFirmware(fw);
    if (best === null || best === user.exploitChain) return false;
    if (typeof isChainSupported === 'function' && !isChainSupported(best, fw)) return false;

    var oldLabel = typeof getChainLabel === 'function' ? getChainLabel(user.exploitChain) : user.exploitChain;
    var newLabel = typeof getChainLabel === 'function' ? getChainLabel(best) : best;

    if (typeof exploitChain === 'function') exploitChain(best);
    if (typeof loadExploitChain === 'function') loadExploitChain();
    if (typeof log === 'function') {
        log('Smart retry: ' + oldLabel + ' -> ' + newLabel + ' (better local results)', 'yellow');
    }
    renderChainStats();
    return true;
}

function renderChainStats() {
    var el = document.getElementById('chainStatsHint');
    if (!el) return;

    var fw = (typeof window.ps4Fw !== 'undefined' && window.ps4Fw) ? window.ps4Fw : null;
    if (!fw && typeof user !== 'undefined') fw = user.ps4Fw;
    if (!fw) {
        el.textContent = 'Local results appear after the console is detected.';
        return;
    }

    var available = getAvailableChains(fw);
    if (!available.length) {
        el.textContent = 'No supported exploit chain for this firmware.';
        return;
    }

    var parts = [];
    var best = getBestChainForFirmware(fw);
    for (var i = 0; i < available.length; i++) {
        var id = available[i];
        var stats = wkReadChainStats(id);
        var label = typeof getChainLabel === 'function' ? getChainLabel(id) : ('Chain ' + id);
        var text = label + ': ';
        if (stats.attempts) {
            text += stats.success + '/' + stats.attempts + ' (' + Math.round(wkChainRate(stats) * 100) + '%)';
        } else {
            text += 'no local data';
        }
        if (id === best) text += ' - recommended';
        parts.push(text);
    }
    el.textContent = 'Local results - ' + parts.join(' | ');
}

function maybeEnableBareboneFallback() {
    if (!getSmartChain()) return false;
    if (typeof user === 'undefined' || user.bareboneJB) return false;

    var attempts = storage.session.getNumber('jbSessionAttempts', 0);
    if (attempts < 3) return false;
    if (typeof setBareboneJB !== 'function') return false;

    setBareboneJB(true);
    storage.session.set('autoBareboneFallback', true);
    if (typeof log === 'function') {
        log('Reliability fallback: Barebone mode enabled for the next attempt.', 'yellow');
    }
    return true;
}

function noteMemoryPressure(message) {
    var text = String(message || '');
    var hardPanic = /failed to find slave|kernel panic/i.test(text);
    var memoryError = /not enough free|out of memory|no free memory|\boom\b/i.test(text);
    if (!hardPanic && !memoryError) return;

    var count = storage.session.getNumber('memoryPressureCount', 0) + 1;
    storage.session.set('memoryPressureCount', count);

    if (hardPanic) {
        storage.session.set('hardPanic', true);
        storage.set('autoJbRetry', false);
        storage.session.set('autoJbRetry', false);
        if (typeof ui !== 'undefined' && ui.clickToStartText) {
            ui.clickToStartText.textContent = 'Kernel panic detected. Hold the power button, cold-boot, then start again.';
        }
    } else if (count >= 5) {
        storage.set('autoJbRetry', false);
        storage.session.set('autoJbRetry', false);
    } else if (count >= 3) {
        maybeEnableBareboneFallback();
    }

    renderRecoveryHint();
}

function renderRecoveryHint() {
    var el = document.getElementById('recoveryHint');
    if (!el) return;

    var attempts = storage.session.getNumber('jbSessionAttempts', 0);
    var memoryErrors = storage.session.getNumber('memoryPressureCount', 0);
    var hardPanic = storage.session.getBoolean('hardPanic', false);

    if (hardPanic) {
        el.classList.remove('hidden');
        el.textContent = 'Kernel panic / failed to find slave detected. Hold the PS4 power button until it is fully off, ' +
            'wait a few seconds, then cold-boot and try again. Do not keep retrying from this browser session.';
        return;
    }

    if (attempts < 3 && memoryErrors < 3) {
        el.classList.add('hidden');
        el.textContent = '';
        return;
    }

    el.classList.remove('hidden');
    var barebone = (typeof user !== 'undefined' && user.bareboneJB);
    var retryPaused = !storage.getBoolean('autoJbRetry', true);
    el.textContent = 'This session has had ' + attempts + ' attempt(s)' +
        (memoryErrors ? ' and ' + memoryErrors + ' memory-pressure warning(s)' : '') + '. ' +
        (barebone ? 'Barebone mode is on for the next attempt. ' : '') +
        (retryPaused ? 'Auto-retry is paused. ' : '') +
        'Cold-boot the PS4, close other browser tabs, and clear the browser cache before trying again. ' +
        'Higher firmware has lower exploit reliability.';
}

function prepareJailbreakAttempt() {
    // Stop cache work and drop the hidden cache iframe before the exploit so
    // they do not compete for the PS4 browser's small memory budget.
    try {
        if (typeof terminateCache === 'function') terminateCache();
    } catch (e) { }

    try {
        var cacheFrame = document.getElementById('cacheFrame');
        if (cacheFrame) {
            cacheFrame.src = 'about:blank';
            if (cacheFrame.parentNode) cacheFrame.parentNode.removeChild(cacheFrame);
        }
    } catch (e) { }

    try {
        if (typeof window.gc === 'function') window.gc();
    } catch (e) { }

    setJailbreakRunning(true);
    if (document.body) document.body.classList.add('jb-running');
}

function noteJailbreakAttempt() {
    // A new manual attempt after a cold boot is allowed to clear the old panic flag.
    if (storage.session.getBoolean('hardPanic', false)) {
        storage.session.remove('hardPanic');
        storage.session.remove('memoryPressureCount');
    }

    var attempts = storage.session.getNumber('jbSessionAttempts', 0) + 1;
    storage.session.set('jbSessionAttempts', attempts);
    if (typeof user !== 'undefined') recordChainAttempt(user.exploitChain);
    if (attempts >= 3) maybeEnableBareboneFallback();
    renderRecoveryHint();
}

function noteJailbreakSuccess() {
    storage.session.remove('jbSessionAttempts');
    storage.session.remove('memoryPressureCount');
    storage.session.remove('hardPanic');
    setJailbreakRunning(false);
    var chain = storage.session.getNumber('lastChainAttempt', null);
    if (chain !== null && typeof user !== 'undefined') {
        recordChainSuccess(chain);
    } else if (typeof user !== 'undefined') {
        recordChainSuccess(user.exploitChain);
    }

    // If barebone mode was only a retry fallback, restore the user's setting.
    if (storage.session.getBoolean('autoBareboneFallback', false)) {
        try { localStorage.setItem('bareboneJB', 'false'); } catch (e) { }
        if (typeof user !== 'undefined') user.bareboneJB = false;
        if (typeof setBareboneJB === 'function') setBareboneJB(false);
        storage.session.remove('autoBareboneFallback');
    }

    markJailbreakRunning(false);
    renderRecoveryHint();
    renderChainStats();
}

function markJailbreakRunning(running) {
    setJailbreakRunning(running);
    if (!document.body) return;
    if (running) document.body.classList.add('jb-running');
    else document.body.classList.remove('jb-running');
}

function initReliabilityUi() {
    var input = document.getElementById('smartChainInput');
    if (input) input.checked = getSmartChain();
    renderChainStats();
    renderRecoveryHint();
}

if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initReliabilityUi);
} else {
    initReliabilityUi();
}
