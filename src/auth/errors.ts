import type { OAuthAuthErrorReason } from "./types.js";

export interface OAuthAuthErrorOptions {
  reason: OAuthAuthErrorReason;
  message: string;
  wipeRequired?: boolean;
  takeover?: boolean;
  httpStatus?: number;
  oauthError?: string;
  oauthErrorDescription?: string;
  cause?: unknown;
}

export class OAuthAuthError extends Error {
  readonly reason: OAuthAuthErrorReason;
  readonly wipeRequired: boolean;
  readonly takeover: boolean;
  readonly httpStatus?: number;
  readonly oauthError?: string;
  readonly oauthErrorDescription?: string;

  constructor(options: OAuthAuthErrorOptions) {
    super(options.message, options.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = "OAuthAuthError";
    this.reason = options.reason;
    this.wipeRequired = options.wipeRequired ?? false;
    this.takeover = options.takeover ?? false;
    this.httpStatus = options.httpStatus;
    this.oauthError = options.oauthError;
    this.oauthErrorDescription = options.oauthErrorDescription;
  }
}
