(() => {
  async function applyAdminMenu() {
    try {
      const response = await fetch("/api/me", {
        credentials: "same-origin",
        cache: "no-store"
      });
      if (!response.ok) throw new Error("Admin session unavailable");
      const data = await response.json();
      if (data.status === "success" && data.admin) return;
    } catch (error) {
      // Fail closed if the admin session cannot be verified.
    }

    document.querySelectorAll('a[href]').forEach((link) => {
      try {
        const url = new URL(link.href, window.location.href);
        if (url.pathname.endsWith("/customerservice-management.html")) {
          link.remove();
        }
      } catch (_) {}
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", applyAdminMenu, { once: true });
  } else {
    applyAdminMenu();
  }
})();
