/**
 * Snoopy Platform Abstraction (Dual-Target).
 *
 * All OS interactions (clipboard, secure storage, notifications, intents, network)
 * flow through this contract so the core engine never imports Android-only APIs.
 * The standalone adapter is pure Node/browser-friendly; the Android Studio app
 * provides its own adapter implementing the same interface.
 */

/**
 * @typedef {'standalone'|'android'} PlatformName
 */

/**
 * @typedef {Object} IPlatformAdapter
 * @property {PlatformName} platformName
 * @property {() => Promise<string|null>} readClipboardText
 * @property {(key: string) => Promise<string|null>} getSecureItem
 * @property {(key: string, value: string) => Promise<void>} setSecureItem
 * @property {(input: {title: string, message: string, riskLevel: 'low'|'medium'|'high'}) => Promise<void>} showSafetyAlert
 * @property {(text: string) => Promise<boolean>} shareText
 * @property {(url: string) => Promise<boolean>} canOpenUrl
 * @property {() => Promise<boolean>} isNetworkAvailable
 * @property {() => Promise<string[]>} listSupportedInputSurfaces
 */

export const PLATFORM_NAMES = Object.freeze(['standalone', 'android']);

/**
 * Minimal fail-closed implementation used when no adapter is supplied
 * (e.g. CLI, tests, or a missed platform bridge).
 */
export class NullPlatformAdapter {
  constructor(platformName = 'standalone') {
    this.platformName = platformName;
  }

  async readClipboardText() {
    return null;
  }

  async getSecureItem() {
    return null;
  }

  async setSecureItem() {
    // No-op by design: never persist on a null adapter.
  }

  async showSafetyAlert() {
    // No-op: callers must render alerts through their own UI.
  }

  async shareText() {
    return false;
  }

  async canOpenUrl() {
    return false;
  }

  async isNetworkAvailable() {
    return false;
  }

  async listSupportedInputSurfaces() {
    return ['paste'];
  }
}

export function assertPlatformName(name) {
  if (!PLATFORM_NAMES.includes(name)) {
    throw new Error(`Unsupported platformName: ${name}`);
  }
  return name;
}