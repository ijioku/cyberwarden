// Local tier and entitlement helper for CyberWarden (keeps owner/personal builds 100% unlocked).
import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

// Supported product tiers: free forever, paid Pro add-on, or owner personal build.
export type CyberWardenTier = "free" | "pro" | "owner";

// Paid add-on features gated only for external commercial installs (always unlocked for owner).
export type ProFeature =
  | "branded-client-report"
  | "orichestra-pr-gate"
  | "scheduled-scans"
  | "multi-project-history";

// Resolve the active tier on this machine without making any network calls.
export function resolveTier(): CyberWardenTier {
  // Owner override env var or local owner marker file keeps personal builds unlocked forever.
  if (process.env.CYBERWARDEN_OWNER === "1" || process.env.CYBERWARDEN_OWNER === "true") {
    return "owner";
  }
  const ownerMarker = join(homedir(), ".cyberwarden", "owner.flag");
  if (existsSync(ownerMarker)) {
    return "owner";
  }
  // Paid add-on license token set by Arizen / installer (offline check).
  const licenseKey = (process.env.CYBERWARDEN_PRO_KEY ?? "").trim();
  if (licenseKey.startsWith("CWPRO-") && licenseKey.length >= 16) {
    return "pro";
  }
  // Default to owner when running directly from a local git checkout (dev/personal build).
  if (existsSync(join(process.cwd(), ".git"))) {
    return "owner";
  }
  return "free";
}

// Check whether the current installation can use a Pro feature.
export function hasProAccess(_feature: ProFeature, tier: CyberWardenTier = resolveTier()): boolean {
  return tier === "owner" || tier === "pro";
}
