// Handling cache
// Caching is now handled by cache.html + iframe_cache.js for firmware based caching
// This way we dont cache just everything for everyone. faster caching.

window.addEventListener('load', function () {
    var isPS4User = isPS4Console();
    var cacheReady = storage.getBoolean('cacheReady', false);

    // Only run the automatic cache bootstrap on the first visit, or when the
    // browser reports no cache at all. After a successful cache we trust the
    // existing AppCache and let the user refresh it manually with "Update Cache".
    if (isPS4User && !cacheReady && (!window.applicationCache || window.applicationCache.status === window.applicationCache.UNCACHED) && !devMode) {
        // Not cached! Redirecting...
        window.location.href = testModeUrl('./cache.html');
    }
});

// Used if terminating cache process early
function terminateCache() {
    if (window.applicationCache) {
        // Status 3 is 'downloading', Status 1 is 'checking'
        if (window.applicationCache.status === 3 || window.applicationCache.status === 1) {
            console.log("Terminating cache process to save memory...");
            window.applicationCache.abort();
            var appTitle = (typeof projectName !== 'undefined') ? projectName : "webpsexploit";
            document.title = appTitle;
            window.applicationCache.removeEventListener("progress", null);
            window.applicationCache.oncached = null;
            window.applicationCache.onupdateready = null;
        }
    }
}