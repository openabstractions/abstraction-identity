// Declarations for index.js, the Node-API connector over the shared IPC C ABI.

export declare const Status: Readonly<{
  Ok: 0;
  Timeout: 1;
  Disconnected: 2;
  IoError: 3;
  InvalidArgument: 4;
  NoMemory: 5;
  InternalError: 6;
  Cancelled: 7;
  Untrusted: 8;
  ProofUnavailable: 9;
  /** Native opt-in proof that initial stream open failed before any protocol write. */
  OpenIoError: 10;
  /** The request is larger than the binding or the endpoint accepts. The call was never dispatched. */
  TooLarge: 11;
  /** The endpoint did not take the request now. The call was never dispatched and may be sent again. */
  Busy: 12;
}>;
export type Status = (typeof Status)[keyof typeof Status];

/** The addon file this connector loads, resolved before any native load. */
export declare function addonPath(): string;

export declare const FrameErrorCode: Readonly<{
  /** The frame is over the binding's maximum, or the endpoint refused it. The call was never dispatched. */
  FrameTooLarge: 'frame_too_large';
  /** The endpoint did not take the request now. The call was never dispatched and may be sent again. */
  RequestBusy: 'request_busy';
}>;
export type FrameErrorCode = (typeof FrameErrorCode)[keyof typeof FrameErrorCode];

export declare class FrameError extends Error {
  constructor(status: Status, message: string, transferred?: number, code?: string);
  status: Status;
  transferred: number;
  /** Typed refusal code, present for a size refusal. */
  code?: FrameErrorCode | string;
}

export interface ServerExpectation {
  principalKind: 1 | 2;
  principal: string;
  program: string;
  /** Set by selectRuntime: the library also checks the server image by its publisher. */
  runtimeSigned?: boolean;
}

export interface FrameOptions {
  /** Milliseconds for the whole call; null or absent adds no limit (IPC-D1). */
  timeout?: number | null;
  deadline?: number | null;
  cancellation?: AbortSignal | null;
  /** Bounds requests and replies; the default is 1 MiB. */
  maxFrame?: number;
  server?: ServerExpectation | null;
  /** Place calls on the endpoint's one channel (the default; FRAMING.md "Channels"); false opens a connection per call. */
  sessions?: boolean;
}

/** The installed per-user runtime's resolver endpoint. */
export declare function runtimeEndpoint(): string;

export interface SelectionOptions {
  /** Milliseconds for the whole call; null or absent adds no limit (IPC-D1). */
  timeout?: number | null;
  deadline?: number | null;
  cancellation?: AbortSignal | null;
}

/**
 * The installed runtime's identity from the shared native selector. Connects to nothing.
 * Rejects with FrameError: Status.Untrusted for no or an ambiguous installation,
 * Status.ProofUnavailable where the platform lacks the facilities.
 */
export declare function selectRuntime(options?: SelectionOptions): Promise<Readonly<ServerExpectation>>;
export declare const ActivationOutcome: Readonly<{None:0; RequestCompleted:1; EndpointPresent:2; UpgradeInProgress:3; Refused:4}>;
export type ActivationOutcome = 0 | 1 | 2 | 3 | 4;
/** Requires a paired native activation extension. Outcomes 1/2 permit a verified retry. */
export declare function activateRuntime(expected: ServerExpectation, options?: SelectionOptions): Promise<ActivationOutcome>;

export declare class NativeConnector {
  supports(scope: string, transport: string): boolean;
  connect(endpoint: string, options?: FrameOptions): FrameTransport;
  runtimeEndpoint(): string;
  selectRuntime(options?: SelectionOptions): Promise<Readonly<ServerExpectation>>;
  activateRuntime(expected: ServerExpectation, options?: SelectionOptions): Promise<ActivationOutcome>;
}

export declare class FrameTransport {
  constructor(endpoint: string, options?: FrameOptions);
  readonly server: Readonly<ServerExpectation> | null;
  readonly endpoint: string;
  readonly timeout: number | null;
  readonly deadline: number | null;
  readonly cancellation: AbortSignal | null;
  readonly maxFrame: number;
  readonly sessions: boolean;
  callScope(): FrameTransport;
  withWaiting(options?: { deadline?: number | null; cancellation?: AbortSignal | null }): FrameTransport;
  exchangeFrame(frame: Uint8Array): Promise<Uint8Array>;
  /** A timed peer receives the remaining milliseconds in decimal between the given parts. Other paths send frame unchanged. */
  exchangeFrameTimed?(frame: Uint8Array, timedHead: Uint8Array, timedTail: Uint8Array): Promise<Uint8Array>;
  writeFrame(frame: Uint8Array): Promise<void>;
}
