import { Platform } from 'react-native';

import Module, { type ArcGISPortalUser } from './ExpoArcgisModule';
import GeometryModule from './ExpoArcgisGeometryModule';
import ExtrasModule from './ExpoArcgisExtrasModule';

/**
 * Stores a login for token-secured services (e.g. a utility-network feature service). Uses the
 * recommended challenge-handler pattern: the SDK requests credentials when it actually hits a
 * secured resource, and a `TokenCredential` is minted for that exact resource — so there's no
 * service URL to match and no need to call this before the content loads. Call once after launch.
 *
 * `tokenExpirationMinutes` sets the lifetime of generated tokens; omit to use the server's default.
 */
export function setTokenCredential(
  username: string,
  password: string,
  tokenExpirationMinutes?: number
): void {
  Module.setTokenCredential(username, password, tokenExpirationMinutes ?? null);
}

/**
 * Installs (or removes) a network-layer handler that trusts **every** TLS server-trust challenge,
 * including self-signed and expired certificates.
 *
 * **For development and on-premises ArcGIS Enterprise only.** Disabling TLS certificate
 * validation makes all SDK network connections vulnerable to man-in-the-middle attacks — never
 * call this with `true` in a production app or against public-internet services.
 *
 * - `true`  → trust all server-trust challenges (bypass certificate validation).
 * - `false` → remove the override and restore normal TLS validation (the default).
 */
export function setAllowUntrustedHosts(allow: boolean): void {
  Module.setAllowUntrustedHosts(allow);
}

/** Clears the stored login and all cached credentials (token + OAuth). */
export function signOut(): Promise<void> {
  return Module.signOut();
}

/**
 * Authenticates the app itself (client id + secret — no user login) against `portalUrl`, caching
 * an app token credential. Use for app-level access to secured services without a user sign-in.
 */
export function setAppCredential(
  portalUrl: string,
  clientId: string,
  clientSecret: string
): Promise<void> {
  return Module.setAppCredential(portalUrl, clientId, clientSecret);
}

/**
 * Opens an OAuth authorization browser and resolves with the redirect URL the provider returns
 * (or `null` if the user cancelled). The consumer supplies this so the module stays free of any
 * browser dependency — e.g. with `expo-web-browser`:
 *
 * ```ts
 * import * as WebBrowser from 'expo-web-browser';
 * const openAuthSession = async (authorizeUrl, redirectUrl) => {
 *   const r = await WebBrowser.openAuthSessionAsync(authorizeUrl, redirectUrl);
 *   return r.type === 'success' ? r.url : null;
 * };
 * ```
 */
export type OpenAuthSession = (authorizeUrl: string, redirectUrl: string) => Promise<string | null>;

/**
 * Signs the user in with OAuth 2.0 and caches the resulting credential, so secured portal items
 * (web maps / scenes from that portal) load afterwards. `redirectUrl` must match a redirect URI
 * registered on your OAuth app. On iOS the SDK presents the auth browser itself; on Android you
 * must pass `openAuthSession` (the module has no browser dependency — you bring your own).
 */

export async function signInWithOAuth(
  portalUrl: string,
  clientId: string,
  redirectUrl: string,
  openAuthSession?: OpenAuthSession
): Promise<void> {
  console.log("[ArcGIS OAuth] STEP 1: Function entered");
  console.log("[ArcGIS OAuth] Platform:", Platform.OS);
  console.log("[ArcGIS OAuth] Portal:", portalUrl);
  console.log("[ArcGIS OAuth] Redirect URI:", redirectUrl);
  console.log("[ArcGIS OAuth] Client ID configured:", Boolean(clientId));

  if (Platform.OS === "ios") {
    console.log("[ArcGIS OAuth] STEP 2: Starting iOS native OAuth");
    await Module.signInWithOAuth(portalUrl, clientId, redirectUrl);
    console.log("[ArcGIS OAuth] iOS OAuth completed");
    return;
  }

  console.log("[ArcGIS OAuth] STEP 2: Android OAuth selected");

  if (!openAuthSession) {
    throw new Error("Android OAuth requires openAuthSession");
  }

  console.log("[ArcGIS OAuth] STEP 3: Calling Module.oauthStart");

  try {
    const authorizeUrl = await Module.oauthStart(
      portalUrl,
      clientId,
      redirectUrl
    );

    console.log("[ArcGIS OAuth] STEP 4: Native oauthStart returned");

    const parsedUrl = new URL(authorizeUrl);

    console.log("[ArcGIS OAuth] Authorization URL:", {
      host: parsedUrl.host,
      pathname: parsedUrl.pathname,
    });

    console.log("[ArcGIS OAuth] STEP 5: Opening browser");

    const redirect = await openAuthSession(authorizeUrl, redirectUrl);

    console.log("[ArcGIS OAuth] STEP 6: Browser returned");

    if (redirect) {
      console.log("[ArcGIS OAuth] STEP 7: Calling oauthComplete");
      await Module.oauthComplete(redirect);
      console.log("[ArcGIS OAuth] STEP 8: OAuth completed");
    } else {
      throw new Error("OAuth sign-in was cancelled");
    }
  } catch (error) {
    console.error("[ArcGIS OAuth] FAILED:", error);
    throw error;
  }
}


/**
 * Swaps the in-memory credential store for a **persistent** one backed by the platform secure
 * storage (iOS Keychain / Android EncryptedSharedPreferences). After this call any credential
 * added to the store — via `setTokenCredential`, `signInWithOAuth`, `setAppCredential`, or the
 * automatic challenge-handler — will survive app restarts.
 *
 * Call once on app start, before any secured resource is loaded. Awaiting it ensures the swap
 * is complete before the SDK attempts to make any authenticated request.
 *
 * Registered on the geometry module (not the main module) to stay within the Android JVM 64 KB
 * method-size limit.
 */
export function enablePersistentCredentialStore(): Promise<void> {
  return GeometryModule.enablePersistentCredentialStore();
}

/**
 * Removes all credentials from the current store (persistent or in-memory) and resets it to a
 * fresh in-memory store. Combines the effect of `signOut` (clears runtime credentials) and
 * additionally discards any credentials persisted on the device. Call this when the user
 * explicitly logs out and you want to ensure no credentials are left on disk.
 *
 * Note: this does **not** revoke OAuth tokens on the server — it only removes them locally.
 *
 * Registered on the geometry module (not the main module) to stay within the Android JVM 64 KB
 * method-size limit.
 */
export function clearCredentialStore(): Promise<void> {
  return GeometryModule.clearCredentialStore();
}

/**
 * Pre-generates a `TokenCredential` for a **specific** service URL and adds it directly to the
 * credential store, so that service uses a dedicated login independently of any other challenge-
 * handler credential. Use this when different services require different logins.
 *
 * The token is minted eagerly (the call suspends until the server responds), then stored scoped
 * to `serviceUrl`. If a credential for that URL already exists in the store it is **replaced**
 * (the SDK's `add(for:)` / `add(credential, url)` overload updates the entry for that origin).
 *
 * `tokenExpirationMinutes` is optional; the server's default expiry is used when omitted.
 *
 * Registered on the extras module to stay within the Android JVM 64 KB method-size limit.
 */
export function setServiceCredential(
  serviceUrl: string,
  username: string,
  password: string,
  tokenExpirationMinutes?: number
): Promise<void> {
  return ExtrasModule.setServiceCredential(serviceUrl, username, password, tokenExpirationMinutes ?? null);
}

export function getPortalUser(
  portalUrl: string,
): Promise<ArcGISPortalUser | null> {
  return Module.getPortalUser(portalUrl);
}