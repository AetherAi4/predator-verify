// SPDX-License-Identifier: MIT
/** Public v1 coverage wire format. Optional fields are represented as explicit nulls. */
export type Digest = `sha256:${string}`;
export type Answer = 'matches' | 'different' | 'unknown';
export type ObservationStatus = Answer | 'expired' | 'cached';
export interface Observation {
  asset: string; check: string; answer: Answer; context: Digest; evidence: Digest | null;
  observed_ms: number; expires_ms: number | null; cached: boolean;
}
export interface Statement {
  schema: 'predator.verify-assessment/v1'; assessment: string; sequence: number; previous: Digest | null;
  at_ms: number; complete: boolean; source_digest: Digest; rows: Observation[];
}
export interface Envelope { alg: 'ed25519'; statement: Statement; signature: string }
export interface History { schema: 'predator.verify-assessment-history/v1'; snapshots: Envelope[] }
export interface Pins { schema: 'predator.verify-assessment-pins/v1'; assessment: string;
  key: Digest; head: Digest; baseline: Digest | null; cutoff_ms: number }
export type Change = 'absent'|'incomplete'|'context_changed'|'unknown'|'expired'|'cached'|'first'|
  'previous_unknown'|'previous_expired'|'previous_cached'|'no_new_evidence'|'still_matching'|'newly_different'|'now_matches'|'still_different';
export type Slot = (Observation & {status: ObservationStatus}) | null;
export interface ReportRow { asset: string; check: string; membership: 'reported'|'missing'|'additional'|'previous_only'|null;
  change: Change; expected: Slot; previous: Slot; latest: Slot; fact: string; gap: string; request: string }
export interface CoverageReport {
  schema: 'predator.verify-assessment-review/v1'; assessment: string; head: Digest; baseline: Digest|null;
  key: Digest; pins_digest: Digest; cutoff_ms: number; complete: boolean;
  latest_sequence: number; previous_sequence: number|null;
  summary: {reported:number;expected:number|null;expected_reported:number|null;missing:number|null;additional:number|null;no_longer_reported:number|null};
  rows: ReportRow[]; trust:'producer_signature_verified_by_cli'|'not_evaluated'; custody:'not_assessed'; limitation:string;
}
export const SNAPSHOT: Statement['schema'], HISTORY: History['schema'], PINS: Pins['schema'], REPORT: CoverageReport['schema'];
export const MAX_BYTES: number, MAX_SWEEPS: number, MAX_ROWS: number;
export function parseInput(text: string, max?: number): unknown;
export function checkStatement(statement: unknown): Statement;
export function checkPins(pins: unknown): Pins;
export function canonical(value: unknown): string;
export function fingerprint(value: unknown): Digest;
export function signatureMessage(statement: Statement): Uint8Array;
export function verifyCoverage(historyText: string, pinsText: string, keyPem: string): CoverageReport;
/** Projection only. No signature verification. */
export function project(statements: Statement[], baseline: Statement|null, pins: Pins): CoverageReport;
export function renderText(report: CoverageReport): string;
export function renderHtml(report: CoverageReport): string;
