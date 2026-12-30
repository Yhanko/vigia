// Vigia Web Push Service Worker (Phase 5, README §7.7).
// Receives PII-free alert preview payloads and navigates safely to same-origin paths.

// Only pages of this application open: "//host" also starts with a slash.
function isLocalPath(url) {
  if (typeof url !== "string" || !url.startsWith("/")) return false;
  try {
    return new URL(url, self.location.origin).origin === self.location.origin;
  } catch {
    return false;
  }
}

self.addEventListener("push", (event) => {
  if (!event.data) return;

  let payload = { title: "Vigia Alert", body: "Novo alerta disponível.", url: "/" };
  try {
    const parsed = event.data.json();
    if (parsed && typeof parsed === "object") {
      payload = {
        title: typeof parsed.title === "string" ? parsed.title : payload.title,
        body: typeof parsed.body === "string" ? parsed.body : payload.body,
        url: isLocalPath(parsed.url) ? parsed.url : "/",
        tag: typeof parsed.tag === "string" ? parsed.tag : undefined,
      };
    }
  } catch {
    // Fallback to safe generic preview when payload is not JSON.
  }

  event.waitUntil(
    self.registration.showNotification(payload.title, {
      body: payload.body,
      tag: payload.tag,
      data: { url: payload.url },
    }),
  );
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const target =
    event.notification.data &&
    isLocalPath(event.notification.data.url)
      ? event.notification.data.url
      : "/";

  event.waitUntil(self.clients.openWindow(target));
});
