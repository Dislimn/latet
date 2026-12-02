/**
 * Compile-time UI feature flags for the LATET desktop interface.
 *
 * Non-destructive pause switches allow hiding companion modules (such as the
 * zero-key Chrome Companion Bridge while focusing on standalone desktop
 * release packaging) without deleting underlying Rust IPC or UI components.
 */
export const FEATURES = {
  browserBridgeUi: false,
} as const;
