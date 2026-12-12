/**
 * Neutral credential data contracts.
 *
 * Types only: importing this module never creates Engineer authority.
 */
import type {DelegatedPermission} from "./delegated-permission.ts";

export interface CredentialStatusInput {
  type: "BitstringStatusListEntry";
  statusPurpose: "revocation";
  statusListIndex: string;
  statusListCredential: string;
}

export interface IssuedDelegationCredential {
  "@context": string[];
  type: string[];
  id: string;
  issuer: string;
  /** Canonical rendering of the authenticated issuedAtNs (UTC, 9 fractional digits). */
  validFrom: string;
  /** Canonical rendering of the authenticated expiresAtNs (UTC, 9 fractional digits). */
  validUntil: string;
  credentialStatus?: CredentialStatusInput;
  credentialSubject: {
    sub: string;
    per: DelegatedPermission[];
    [key: string]: unknown;
  };
  [key: string]: unknown;
}

/** Trusted native Engineer credential config; no HTTP transport dependency. */
export interface TrustedEngineerCoreConfig {
 readonly bearerToken:string;
 readonly timeoutMs?:number;
 /** Operator-pinned native Unix socket; never an LLM/Task parameter. */
 readonly nativeSocketPath?:string;
}
