// The runtime publisher check's choice, shared by the Node and Bun connectors.

/** oa_ipc_features() bit of a library that reads require_runtime_signer. */
export const featureRuntimeSigner = 64;
let uncheckedPublisherNoted = false;

/**
 * Whether a call to server asks the library for the runtime publisher check:
 * a selected runtime does when the library's features report that it reads
 * the field. With an older library the call goes as version 1, and the
 * process says so once.
 */
export function requireRuntimeSigner(server, features) {
  if (server?.runtimeSigned !== true) return false;
  if ((features & featureRuntimeSigner) !== 0) return true;
  if (!uncheckedPublisherNoted) {
    uncheckedPublisherNoted = true;
    console.warn("abstraction_ipc: this library cannot check the runtime's publisher; connecting as before");
  }
  return false;
}
