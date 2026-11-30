(() => {
    let timer = null;

    async function sendHeartbeat() {
        if (document.hidden) return;

        try {
            await fetch("/api/workbench/heartbeat", {
                method: "POST",
                credentials: "same-origin",
                cache: "no-store"
            });
        } catch (error) {
            console.error("Workbench heartbeat failed:", error);
        }
    }

    function startHeartbeat() {
        if (timer) return;
        sendHeartbeat();
        timer = setInterval(sendHeartbeat, 20000);
    }

    function stopHeartbeat() {
        if (timer) {
            clearInterval(timer);
            timer = null;
        }
    }

    document.addEventListener("visibilitychange", () => {
        if (document.hidden) {
            stopHeartbeat();
        } else {
            startHeartbeat();
        }
    });

    window.addEventListener("pagehide", stopHeartbeat);

    startHeartbeat();
})();
