// Web Push (VAPID) subscription registration helper for the Vigia SPA (Phase 5).

export interface WebPushSubscriptionPayload {
  endpoint: string;
  keys: {
    p256dh: string;
    auth: string;
  };
  name?: string;
}

/**
 * Converts a URL-safe base64 VAPID public key into the Uint8Array expected by
 * PushManager.subscribe({ applicationServerKey }).
 */
export function urlBase64ToUint8Array(
  base64String: string,
): Uint8Array<ArrayBuffer> {
  const padding = "=".repeat((4 - (base64String.length % 4)) % 4);
  const base64 = (base64String + padding).replace(/-/g, "+").replace(/_/g, "/");
  const rawData = atob(base64);
  const buffer = new ArrayBuffer(rawData.length);
  const outputArray = new Uint8Array(buffer);
  for (let i = 0; i < rawData.length; i += 1) {
    outputArray[i] = rawData.charCodeAt(i);
  }
  return outputArray;
}

export function isWebPushSupported(): boolean {
  return (
    typeof window !== "undefined" &&
    "serviceWorker" in navigator &&
    "PushManager" in window &&
    "Notification" in window
  );
}

/**
 * Registers /vigia-sw.js, requests notification permission, subscribes via VAPID,
 * and returns the serialized subscription payload ready to POST to Vigia API.
 */
export async function subscribeBrowserWebPush(
  vapidPublicKey: string,
  deviceName?: string,
): Promise<WebPushSubscriptionPayload> {
  if (!isWebPushSupported()) {
    throw new Error("Web Push não é suportado neste navegador.");
  }
  const permission = await Notification.requestPermission();
  if (permission !== "granted") {
    throw new Error("Permissão de notificações não concedida.");
  }
  const registration = await navigator.serviceWorker.register("/vigia-sw.js", {
    scope: "/",
  });
  const existing = await registration.pushManager.getSubscription();
  const subscription =
    existing ??
    (await registration.pushManager.subscribe({
      userVisibleOnly: true,
      applicationServerKey: urlBase64ToUint8Array(vapidPublicKey),
    }));

  const json = subscription.toJSON();
  if (!json.endpoint || !json.keys?.p256dh || !json.keys?.auth) {
    throw new Error("Subscrição Web Push incompleta.");
  }
  return {
    endpoint: json.endpoint,
    keys: {
      p256dh: json.keys.p256dh,
      auth: json.keys.auth,
    },
    name: deviceName,
  };
}
